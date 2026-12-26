"""Tests for the D1 config-write isolation wrapper.

These tests use fake home trees under a temporary directory. They never point
the wrapper, the sandbox or a probe at the developer's real config paths.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location(
    "d1_config_isolation", HERE / "d1_config_isolation.py"
)
assert SPEC and SPEC.loader
isolation = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = isolation
SPEC.loader.exec_module(isolation)


def fake_roots(tmp: Path) -> dict[str, str]:
    tmp = Path(os.path.realpath(os.path.abspath(str(tmp))))
    return {
        "HOME": str(tmp / "home"),
        "USERPROFILE": str(tmp / "win-home"),
        "APPDATA": str(tmp / "win-home" / "AppData" / "Roaming"),
        "LOCALAPPDATA": str(tmp / "win-home" / "AppData" / "Local"),
        "PROGRAMDATA": str(tmp / "programdata"),
        "OneDrive": str(tmp / "win-home" / "OneDrive"),
        "CODEX_HOME": str(tmp / "codex"),
        "CLAUDE_CONFIG_DIR": str(tmp / "claude"),
        "HERMES_HOME": str(tmp / "hermes"),
        "CLAUDE_DESKTOP_CONFIG_DIR": str(tmp / "claude-desktop"),
        "XDG_CONFIG_HOME": str(tmp / "xdg" / "config"),
        "XDG_DATA_HOME": str(tmp / "xdg" / "data"),
        "XDG_STATE_HOME": str(tmp / "xdg" / "state"),
        "XDG_CACHE_HOME": str(tmp / "xdg" / "cache"),
    }


def make_tree(env: dict[str, str], *, windows: bool = False) -> None:
    """Create configured roots and harmless stand-ins for client files."""
    for key in isolation.CONFIG_ROOT_KEYS + (
        isolation.WINDOWS_ROOT_KEYS if windows else ()
    ):
        root = Path(env[key])
        root.mkdir(parents=True, exist_ok=True)
        (root / "sample.txt").write_text("sample", encoding="utf-8")
    home = Path(env["USERPROFILE"] if windows else env["HOME"])
    home.mkdir(parents=True, exist_ok=True)
    (home / "sample.txt").write_text("sample", encoding="utf-8")
    if windows:
        for name in ("Claude", "Code"):
            (Path(env["APPDATA"]) / name).mkdir(exist_ok=True)
            (Path(env["APPDATA"]) / name / "settings.json").write_text("{}")
        (Path(env["LOCALAPPDATA"]) / "Claude").mkdir(parents=True, exist_ok=True)
    else:
        (home / ".claude").mkdir(exist_ok=True)
        (home / ".claude" / "settings.json").write_text('{"sample": true}')
        (home / ".codex").mkdir(exist_ok=True)
        (home / ".codex" / "config.toml").write_text("model = 'x'")
        support = home / "Library" / "Application Support" / "Claude"
        support.mkdir(parents=True, exist_ok=True)
        (support / "settings.json").write_text("{}")


def protected_fixture(env: dict[str, str]):
    with mock.patch.object(isolation, "_account_home", return_value=env["HOME"]):
        return isolation.build_protected(env, "darwin")


class ProtectedTreeTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "requires POSIX account lookup")
    def test_os_account_and_distinct_inherited_home_are_both_protected(self):
        import pwd

        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw).resolve()
            account, inherited = tmp / "account", tmp / "inherited"
            account.mkdir()
            inherited.mkdir()
            def account_by_uid(uid):
                self.assertEqual(uid, os.geteuid())
                return SimpleNamespace(pw_dir=str(account))

            with mock.patch.object(pwd, "getpwuid", side_effect=account_by_uid):
                protected = isolation.build_protected({"HOME": str(inherited)}, "darwin")
            self.assertEqual(protected.roots, (account, inherited))
            for home in (account, inherited):
                self.assertIn(home / ".config/Claude-3p/configLibrary", protected.candidates)

    def test_posix_roots_include_original_config_variables_and_xdg(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            env = fake_roots(root)
            make_tree(env)
            protected = protected_fixture(env)
            for key in (
                "HOME",
                "CODEX_HOME",
                "CLAUDE_CONFIG_DIR",
                "HERMES_HOME",
                "CLAUDE_DESKTOP_CONFIG_DIR",
                "XDG_CONFIG_HOME",
                "XDG_DATA_HOME",
                "XDG_STATE_HOME",
                "XDG_CACHE_HOME",
            ):
                self.assertIn(Path(os.path.realpath(env[key])), protected.roots, key)
            texts = {str(path) for path in protected.candidates}
            home = Path(os.path.realpath(env["HOME"]))
            self.assertIn(str(home / ".claude"), texts)
            self.assertIn(str(home / ".claude.json"), texts)
            self.assertIn(
                str(home / "Library" / "Application Support" / "Claude"), texts
            )
            self.assertIn(str(Path(os.path.realpath(env["CODEX_HOME"]))), texts)

    def test_missing_account_home_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            Path(env["HOME"]).mkdir()
            with mock.patch.object(isolation, "_account_home", return_value=str(Path(raw) / "missing")):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.build_protected(env, "darwin")

    def test_missing_inherited_home_uses_the_os_account_only(self):
        with tempfile.TemporaryDirectory() as raw:
            account = Path(raw).resolve()
            with mock.patch.object(isolation, "_account_home", return_value=str(account)):
                protected = isolation.build_protected({}, "darwin")
            self.assertEqual(protected.roots, (account,))

    def test_relative_inherited_home_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            with mock.patch.object(isolation, "_account_home", return_value=str(Path(raw).resolve())):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.build_protected({"HOME": "relative"}, "darwin")

    def test_new_client_dirs_are_protected_and_roo_code_is_gone(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = protected_fixture(env)
            texts = {str(path) for path in protected.candidates}
            home = Path(os.path.realpath(env["HOME"]))
            self.assertIn(str(home / ".qoder"), texts)
            self.assertNotIn("Roo Code", isolation.WINDOWS_CLIENT_DIRS)
            for name in ("OpenHands Agent Canvas", "Qoder"):
                self.assertIn(name, isolation.WINDOWS_CLIENT_DIRS)
            self.assertNotIn("roo", isolation.POSIX_DOT_DIRS)
            self.assertIn(".qoder", isolation.POSIX_DOT_DIRS)
            self.assertIn(".strix", isolation.POSIX_DOT_DIRS)
            self.assertIn(".zcode", isolation.POSIX_DOT_DIRS)
            self.assertIn("ZCode", isolation.WINDOWS_CLIENT_DIRS)
            self.assertIn(str(home / ".zcode"), texts)

    def test_relative_configured_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            Path(env["HOME"]).mkdir()
            env["CODEX_HOME"] = "relative/codex"
            with self.assertRaises(isolation.IsolationUnavailable):
                protected_fixture(env)

    def test_absent_configured_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            shutil.rmtree(env["CODEX_HOME"])
            with self.assertRaises(isolation.IsolationUnavailable):
                protected_fixture(env)

    def test_symlinked_candidate_fails_closed_without_following_its_target(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            make_tree(env)
            home = Path(env["HOME"])
            target = tmp / "external-credentials"
            target.mkdir()
            (home / ".claude").rename(home / ".claude-real")
            try:
                os.symlink(target, home / ".claude", target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            with self.assertRaisesRegex(isolation.IsolationUnavailable, "redirected protected path"):
                protected_fixture(env)

    def test_broken_candidate_symlink_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            link = Path(env["HOME"]) / ".claude"
            shutil.rmtree(link)
            try:
                os.symlink(link / "missing", link)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create symlinks")
            with self.assertRaises(isolation.IsolationUnavailable):
                protected_fixture(env)

    def test_redirected_inherited_home_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw).resolve()
            account = tmp / "account"
            account.mkdir()
            redirect = tmp / "redirect"
            try:
                redirect.symlink_to(account, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            with (mock.patch.object(isolation, "_account_home", return_value=str(account)),
                  self.assertRaisesRegex(isolation.IsolationUnavailable, "redirected protected path")):
                isolation.build_protected({"HOME": str(redirect)}, "darwin")

    def test_windows_roots_and_candidates_cover_appdata_and_localappdata(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            make_tree(env, windows=True)
            with mock.patch.object(isolation, "_windows_known_folders", return_value=[]):
                protected = isolation.build_protected(env, "win32")
            for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "OneDrive"):
                self.assertIn(Path(os.path.realpath(env[key])), protected.roots, key)
            texts = {str(path) for path in protected.candidates}
            appdata = Path(os.path.realpath(env["APPDATA"]))
            local = Path(os.path.realpath(env["LOCALAPPDATA"]))
            self.assertIn(str(appdata / "Claude"), texts)
            self.assertIn(str(local / "Claude"), texts)
            self.assertIn(str(appdata / "Code"), texts)


class BackendTests(unittest.TestCase):
    def test_untrusted_launcher_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            fake = Path(raw) / "sandbox-exec"
            fake.write_text("#!/bin/sh\n", encoding="utf-8")
            os.chmod(fake, 0o777)
            with mock.patch.object(isolation, "SANDBOX_EXEC", fake):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.require_backend("darwin")


@unittest.skipIf(os.name == "nt", "POSIX directory modes are not meaningful on Windows")
class AllocationTests(unittest.TestCase):
    def test_default_temp_selection_never_calls_gettempdir(self):
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw).resolve()
            with (mock.patch.object(isolation, "DEFAULT_TEMP_PARENT", parent),
                  mock.patch.object(tempfile, "gettempdir", side_effect=AssertionError("tempfile probing"))):
                sandbox = isolation.allocate_sandbox(None, ())
            self.assertEqual(sandbox.parent, parent)

    def test_allocation_parent_inside_a_protected_root_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = protected_fixture(env)
            parent = Path(env["HOME"]) / "tmp"
            parent.mkdir()
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.validate_allocation_parent(parent, protected.roots)

    def test_existing_sandbox_path_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = protected_fixture(env)
            existing = Path(raw).resolve() / "already-there"
            existing.mkdir()
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.allocate_sandbox(existing, protected.roots)
            self.assertTrue(existing.is_dir())

    def test_fresh_sandbox_is_private(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = protected_fixture(env)
            sandbox = isolation.allocate_sandbox(Path(raw).resolve() / "fresh", protected.roots)
            self.assertEqual(stat.S_IMODE(sandbox.stat().st_mode), 0o700)

    def test_default_temp_parent_inside_a_protected_root_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = protected_fixture(env)
            before = set(Path(env["HOME"]).iterdir())
            with mock.patch.object(isolation, "DEFAULT_TEMP_PARENT", Path(env["HOME"])):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.allocate_sandbox(None, protected.roots)
            self.assertEqual(set(Path(env["HOME"]).iterdir()), before)


class SnapshotTests(unittest.TestCase):
    def test_postcheck_refuses_redirection_at_an_intermediate_component(self):
        with tempfile.TemporaryDirectory() as raw:
            parent = Path(raw).resolve()
            target = parent / "real"
            target.mkdir()
            candidate = parent / "redirect" / "absent"
            try:
                candidate.parent.symlink_to(target, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            with self.assertRaises(isolation.SnapshotError):
                isolation.snapshot((candidate,))

    def test_snapshot_records_metadata_not_contents(self):
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw).resolve() / ".claude"
            target.mkdir()
            (target / "secret.json").write_text('{"token": "canary"}', encoding="utf-8")
            entries = isolation.snapshot((target,))
            flat = repr(entries)
            self.assertIn("secret.json", flat)
            self.assertNotIn("canary", flat)

    def test_snapshot_records_a_config_file_candidate(self):
        with tempfile.TemporaryDirectory() as raw:
            candidate = Path(raw).resolve() / ".claude.json"
            candidate.write_text("{}", encoding="utf-8")
            entries = isolation.snapshot((candidate,))
            self.assertIn((str(candidate), "file"), [entry[:2] for entry in entries])

    def test_traversal_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw).resolve() / ".claude"
            target.mkdir()

            def failing_walk(path, *, followlinks, onerror):
                onerror(OSError("boom"))
                return iter(())

            with self.assertRaises(isolation.SnapshotError):
                isolation.snapshot((target,), walk=failing_walk)

    def test_verify_unchanged_reports_a_mutation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            candidate = root / "file"
            before = isolation.snapshot((candidate,))
            self.assertEqual(isolation.verify_unchanged(before, before), [])
            candidate.write_text("fixture")
            self.assertTrue(isolation.verify_unchanged(before, isolation.snapshot((candidate,))))

    def test_snapshot_refuses_a_symlink_in_the_protected_tree(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            target = root / "target"
            target.mkdir()
            link = root / "link"
            try:
                os.symlink(target, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            with self.assertRaises(isolation.SnapshotError):
                isolation.snapshot((link,))


class ProbeContractTests(unittest.TestCase):
    def test_manifest_includes_absent_candidates_and_exact_fresh_targets(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw).resolve()
            home, sandbox = tmp / "home", tmp / "sandbox"
            home.mkdir()
            sandbox.mkdir()
            existing, absent = home / "existing", home / "absent"
            existing.write_text("fixture")
            manifest = isolation.probe_expectations(
                isolation.Protected((home,), (existing, absent)), sandbox,
            )
            self.assertEqual(len(manifest), 10)
            self.assertEqual(manifest["file-read-data", str(existing)], "denied")
            self.assertEqual(manifest["file-read-metadata", str(existing)], "denied")
            self.assertEqual(manifest["file-write-create", str(absent)], "denied")
            fresh = [(Path(path), outcome) for (op, path), outcome in manifest.items()
                     if op == "file-write-create" and path != str(absent)]
            self.assertEqual({(path.parent, outcome) for path, outcome in fresh},
                             {(home, "denied"), (sandbox, "allowed")})
            self.assertTrue(all(not path.exists() for path, _ in fresh))

    def test_parent_rejects_wrong_outcome_missing_duplicate_and_extra_rows(self):
        with tempfile.TemporaryDirectory() as raw:
            path, control = str(Path(raw) / "new"), str(Path(raw) / "control")
            denial = ["file-write-create", path, "denied"]
            allowance = ["file-write-create", control, "allowed"]
            understood = {(denial[0], path): "denied", (allowance[0], control): "allowed"}
            for rows, valid in (
                ([denial, allowance], True),
                ([denial], False),
                ([denial, denial], False),
                ([denial, allowance, allowance], False),
                ([[*denial[:2], "allowed"], allowance], False),
                ([{"operation": denial[0], "path": path, "expected": "allowed",
                   "outcome": "allowed"}, allowance], False),
                ([[[], path, "denied"], allowance], False),
            ):
                with self.subTest(rows=rows):
                    result = subprocess.CompletedProcess([], 0, stdout=json.dumps(rows))
                    self.assertIs(isolation.verify_probe(result, understood), valid)


@unittest.skipUnless(sys.platform == "darwin" and isolation.SANDBOX_EXEC.exists(),
                     "requires the macOS Seatbelt launcher")
class WrapperIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = Path(self.temp.name).resolve()
        self.home = self.tmp / "account"
        self.home.mkdir()
        self.sandbox = self.tmp / "sandbox"
        self.guard_path = self.home / ".claude.json"
        self.guard_path.write_text("{}")
        patcher = mock.patch.object(isolation, "_account_home", return_value=str(self.home))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(isolation, "allow_roots", return_value=[self.sandbox])
        patcher.start()
        self.addCleanup(patcher.stop)

    def invoke(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(["--sandbox", str(self.sandbox), *args], environ={}, platform="darwin")
        return code, out.getvalue(), err.getvalue()

    def reported_policy(self, argv, profile, env, cwd, *, capture_output=False):
        if not capture_output:
            raise AssertionError("fixture command unexpectedly launched")
        rows = []
        for op, path in json.loads(argv[-1]):
            allowed = profile.name == "baseline.sb" or Path(path).is_relative_to(self.sandbox)
            rows.append([op, path, "allowed" if allowed else "denied"])
        return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows), stderr="")

    def test_ambiguous_permissive_create_stops_before_command_and_postchecks(self):
        def unproven_create(argv, profile, env, cwd, *, capture_output=False):
            result = self.reported_policy(argv, profile, env, cwd, capture_output=capture_output)
            rows = json.loads(result.stdout)
            # Even one absent path denied in the permissive process breaks the proof.
            match = next(row for row in rows if row[:2] == ["file-write-create", str(self.home / ".codex")])
            match[2] = "denied"
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows), stderr="")

        with mock.patch.object(isolation, "run_in_sandbox", side_effect=unproven_create):
            code, out, err = self.invoke("--", "fixture-only")
        self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
        self.assertNotIn("proof:", out)
        self.assertIn("permissive baseline (including fresh create)", err)
        self.assertIn("postcheck:", out)

    def test_enforcing_policy_must_actually_deny_each_target(self):
        def incomplete_denial(argv, profile, env, cwd, *, capture_output=False):
            result = self.reported_policy(argv, profile, env, cwd, capture_output=capture_output)
            rows = json.loads(result.stdout)
            if profile.name == "seatbelt.sb":
                next(row for row in rows if row[2] == "denied")[2] = "allowed"
            return subprocess.CompletedProcess(argv, 0, stdout=json.dumps(rows), stderr="")

        with mock.patch.object(isolation, "run_in_sandbox", side_effect=incomplete_denial):
            code, out, err = self.invoke("--", "fixture-only")
        self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
        self.assertNotIn("proof:", out)
        self.assertIn("enforcing policy", err)
        self.assertIn("postcheck:", out)

    def test_postcheck_refuses_new_redirection_after_child_fails(self):
        def synthetic_child(argv, profile, env, cwd, *, capture_output=False):
            if capture_output:
                return self.reported_policy(argv, profile, env, cwd, capture_output=True)
            target = self.tmp / "target"
            self.guard_path.rename(target)
            self.guard_path.symlink_to(target)
            return subprocess.CompletedProcess(argv, 7)

        with mock.patch.object(isolation, "run_in_sandbox", side_effect=synthetic_child):
            code, _, err = self.invoke("--", "fixture-only")
        self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
        self.assertIn("postcheck", err)
        self.assertIn("redirected protected path", err)

    def test_real_policy_query_reports_existing_fixture_allow_and_deny(self):
        self.sandbox.mkdir()
        owned = self.sandbox / "owned"
        owned.write_text("fixture")
        profile = self.sandbox / "seatbelt.sb"
        profile.write_text(isolation.seatbelt_profile([self.home], [self.guard_path], [self.sandbox]))
        expected = {("file-write-data", str(owned)): "allowed",
                    ("file-write-data", str(self.guard_path)): "denied",
                    ("file-read-data", str(self.guard_path)): "denied"}
        command = [sys.executable, "-I", "-B", "-S", str(HERE / "d1_config_isolation.py"),
                   "--_probe", json.dumps(list(expected))]
        before = isolation.snapshot((self.guard_path, owned))
        result = isolation.run_in_sandbox(command, profile, {}, str(self.sandbox), capture_output=True)
        self.assertTrue(isolation.verify_probe(result, expected), (result.stdout, result.stderr))
        self.assertEqual(isolation.snapshot((self.guard_path, owned)), before)

    def test_real_check_only_result_requires_both_profiles_and_preserves_fixture(self):
        before = isolation.snapshot((self.home,))
        with mock.patch.object(isolation, "verify_probe", wraps=isolation.verify_probe) as checks:
            code, out, err = self.invoke("--check-only")
        if code == 0:
            self.assertEqual(checks.call_count, 2)
            self.assertIn("OS policy outcomes verified in each profile", out)
        else:
            self.assertEqual(code, isolation.EXIT_GUARD_FAILED, err)
            self.assertIn("OS policy query did not verify", err)
            self.assertNotIn("proof:", out)
        self.assertIn("postcheck:", out)
        self.assertEqual(isolation.snapshot((self.home,)), before)


class FailClosedTests(unittest.TestCase):
    def test_windows_refuses_before_running_the_command(self):
        with tempfile.TemporaryDirectory() as raw:
            marker = Path(raw) / "ran"
            env = fake_roots(Path(raw))
            make_tree(env, windows=True)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--", sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
                    environ=env,
                    platform="win32",
                )
            self.assertEqual(code, isolation.EXIT_ISOLATION_UNAVAILABLE)
            self.assertFalse(marker.exists())
            self.assertIn("Windows", err.getvalue())

    def test_linux_refuses(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(
                ["--check-only"], environ=fake_roots(Path("/tmp/example")), platform="linux"
            )
        self.assertEqual(code, isolation.EXIT_ISOLATION_UNAVAILABLE)
        self.assertIn("BLOCKED", err.getvalue())


if __name__ == "__main__":
    unittest.main()
