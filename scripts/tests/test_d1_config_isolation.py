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
    """Create every configured root and one harmless sample file in each."""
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


def sandboxed_probe(profile_text: str, spec: dict, sandbox: Path):
    profile = sandbox / "test.sb"
    profile.write_text(profile_text, encoding="utf-8")
    return subprocess.run(
        [
            str(isolation.SANDBOX_EXEC),
            "-f",
            str(profile),
            sys.executable,
            str(Path(__file__).resolve().parent / "d1_config_isolation.py"),
            "--_probe",
            json.dumps(spec),
        ],
        capture_output=True,
        text=True,
        env=isolation.isolate_env(os.environ, sandbox, "darwin"),
        cwd=str(sandbox),
    )


class ProtectedTreeTests(unittest.TestCase):
    def test_posix_roots_include_original_config_variables_and_xdg(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            env = fake_roots(root)
            make_tree(env)
            protected = isolation.build_protected(env, "darwin")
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
            env.pop("HOME")
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.build_protected(env, "darwin")

    def test_relative_configured_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            env["CODEX_HOME"] = "relative/codex"
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.build_protected(env, "darwin")

    def test_absent_configured_root_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            shutil.rmtree(env["CODEX_HOME"])
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.build_protected(env, "darwin")

    def test_symlinked_candidate_protects_its_canonical_target(self):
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
            protected = isolation.build_protected(env, "darwin")
            self.assertIn(Path(os.path.realpath(target)), protected.roots)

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
                isolation.build_protected(env, "darwin")

    def test_windows_roots_and_candidates_cover_appdata_and_localappdata(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            make_tree(env, windows=True)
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
    def test_allocation_parent_inside_a_protected_root_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = isolation.build_protected(env, "darwin")
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.validate_allocation_parent(
                    Path(env["HOME"]) / "tmp", protected.roots
                )

    def test_existing_sandbox_path_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = isolation.build_protected(env, "darwin")
            existing = Path(raw) / "already-there"
            existing.mkdir()
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.allocate_sandbox(existing, protected.roots)
            self.assertTrue(existing.is_dir())

    def test_fresh_sandbox_is_private(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = isolation.build_protected(env, "darwin")
            sandbox = isolation.allocate_sandbox(Path(raw) / "fresh", protected.roots)
            self.assertEqual(stat.S_IMODE(sandbox.stat().st_mode), 0o700)

    def test_default_temp_parent_inside_a_protected_root_is_refused(self):
        with tempfile.TemporaryDirectory() as raw:
            env = fake_roots(Path(raw))
            make_tree(env)
            protected = isolation.build_protected(env, "darwin")
            with mock.patch.object(
                isolation.tempfile, "gettempdir", return_value=env["HOME"]
            ):
                with self.assertRaises(isolation.IsolationUnavailable):
                    isolation.allocate_sandbox(None, protected.roots)
            self.assertEqual(
                [path.name for path in Path(env["HOME"]).iterdir() if path.name.startswith("alloto-d1-isolation-")],
                [],
            )

    def test_root_without_a_safe_sample_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw) / "empty"
            root.mkdir()
            with self.assertRaises(isolation.IsolationUnavailable):
                isolation.select_sample(root)


class SnapshotTests(unittest.TestCase):
    def test_snapshot_records_metadata_not_contents(self):
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw) / ".claude"
            target.mkdir()
            (target / "secret.json").write_text('{"token": "canary"}', encoding="utf-8")
            entries = isolation.snapshot((target,))
            flat = repr(entries)
            self.assertIn("secret.json", flat)
            self.assertNotIn("canary", flat)

    def test_snapshot_records_a_config_file_candidate(self):
        with tempfile.TemporaryDirectory() as raw:
            candidate = Path(raw) / ".claude.json"
            candidate.write_text("{}", encoding="utf-8")
            entries = isolation.snapshot((candidate,))
            self.assertEqual(entries[0][1], "file")

    def test_traversal_error_fails_closed(self):
        with tempfile.TemporaryDirectory() as raw:
            target = Path(raw) / ".claude"
            target.mkdir()

            def failing_walk(path, *, followlinks, onerror):
                onerror(OSError("boom"))
                return iter(())

            with self.assertRaises(isolation.SnapshotError):
                isolation.snapshot((target,), walk=failing_walk)

    def test_verify_unchanged_reports_a_mutation(self):
        before = isolation.snapshot((Path("/does/not/exist"),))
        self.assertEqual(isolation.verify_unchanged(before, before), [])
        after = before + [(("/does/not/exist", 1, 0),)]
        self.assertTrue(isolation.verify_unchanged(before, after))

    def test_snapshot_refuses_a_symlink_in_the_protected_tree(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / "target"
            target.mkdir()
            link = root / "link"
            try:
                os.symlink(target, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            with self.assertRaises(isolation.SnapshotError):
                isolation.snapshot((link,))


@unittest.skipUnless(
    sys.platform == "darwin" and isolation.SANDBOX_EXEC.exists(),
    "requires the macOS seatbelt sandbox",
)
class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = Path(os.path.realpath(self.temp.name))
        self.protected = self.tmp / "protected"
        self.protected.mkdir()
        self.sample = self.protected / "sample.txt"
        self.sample.write_text("do not touch", encoding="utf-8")
        self.candidate = self.tmp / "candidate"
        self.candidate.mkdir()
        (self.candidate / "settings.json").write_text("{}", encoding="utf-8")
        self.sandbox = self.tmp / "sandbox"
        self.sandbox.mkdir()
        isolation.prepare_sandbox(self.sandbox)

    def tearDown(self):
        self.temp.cleanup()

    def spec(self):
        return {
            "sandbox": str(self.sandbox),
            "write": [[str(self.protected), str(self.sample)]],
            "read": [str(self.candidate)],
        }

    def test_probe_confirms_denials_without_mutating_the_fake_tree(self):
        profile = isolation.seatbelt_profile(
            [self.protected], [self.candidate], [self.sandbox]
        )
        before = isolation.snapshot((self.protected, self.candidate))
        result = sandboxed_probe(profile, self.spec(), self.sandbox)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        entries = json.loads(result.stdout)
        self.assertTrue(entries)
        self.assertTrue(all(item["outcome"] == item["expected"] for item in entries))
        self.assertEqual(self.sample.read_text(encoding="utf-8"), "do not touch")
        self.assertEqual(isolation.snapshot((self.protected, self.candidate)), before)

    def test_misconfigured_policy_is_rejected_and_writes_nothing(self):
        before = isolation.snapshot((self.protected, self.candidate))
        result = sandboxed_probe(
            "(version 1)\n(allow default)\n", self.spec(), self.sandbox
        )
        self.assertNotEqual(result.returncode, 0)
        entries = json.loads(result.stdout)
        self.assertTrue(any(item["outcome"] == "allowed" for item in entries))
        self.assertEqual(self.sample.read_text(encoding="utf-8"), "do not touch")
        self.assertEqual(isolation.snapshot((self.protected, self.candidate)), before)

    def test_every_expected_denial_is_reported(self):
        profile = isolation.seatbelt_profile(
            [self.protected], [self.candidate], [self.sandbox]
        )
        result = sandboxed_probe(profile, self.spec(), self.sandbox)
        operations = {item["operation"] for item in json.loads(result.stdout)}
        self.assertEqual(
            operations,
            {"write-data", "write-create", "read", "control", "control-link"},
        )


@unittest.skipUnless(
    sys.platform == "darwin" and isolation.SANDBOX_EXEC.exists(),
    "requires the macOS seatbelt sandbox",
)
class WrapperIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.tmp = Path(self.temp.name)
        self.env = fake_roots(self.tmp)
        make_tree(self.env)
        self.sandbox = self.tmp / "sandbox"

    def tearDown(self):
        self.temp.cleanup()

    def test_check_only_runs_the_proof_and_postcheck(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(
                ["--sandbox", str(self.sandbox), "--check-only"],
                environ=self.env,
                platform="darwin",
            )
        self.assertEqual(code, 0, err.getvalue())
        self.assertIn("proof:", out.getvalue())
        self.assertIn("postcheck:", out.getvalue())

    def test_command_cannot_write_a_real_config_candidate(self):
        real = Path(self.env["HOME"]) / ".claude" / "escaped.json"
        marker = self.sandbox / "command-ran"
        command = "\n".join(
            [
                "import pathlib, sys",
                f"pathlib.Path({str(marker)!r}).write_text('ok')",
                "try:",
                f"    pathlib.Path({str(real)!r}).write_text('x')",
                "except PermissionError:",
                "    sys.exit(7)",
                "sys.exit(0)",
            ]
        )
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(
                ["--sandbox", str(self.sandbox), "--", sys.executable, "-c", command],
                environ=self.env,
                platform="darwin",
            )
        self.assertEqual(code, 7, err.getvalue())
        self.assertTrue(marker.exists())
        self.assertFalse(real.exists())
        self.assertIn("postcheck: real client config metadata unchanged", out.getvalue())

    def test_command_cannot_read_a_real_config_candidate(self):
        secret = Path(self.env["HOME"]) / ".claude" / "settings.json"
        command = "\n".join(
            [
                "import pathlib, sys",
                "try:",
                f"    pathlib.Path({str(secret)!r}).read_text()",
                "except PermissionError:",
                "    sys.exit(8)",
                "sys.exit(0)",
            ]
        )
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(
                ["--sandbox", str(self.sandbox), "--", sys.executable, "-c", command],
                environ=self.env,
                platform="darwin",
            )
        self.assertEqual(code, 8, err.getvalue())

    def test_postcheck_fails_when_the_real_candidate_changes(self):
        escaped = Path(self.env["HOME"]) / ".claude" / "escaped.json"

        def mutating_runner(argv, **kwargs):
            escaped.write_text("x", encoding="utf-8")
            return 0

        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(
                ["--sandbox", str(self.sandbox), "--", "ignored"],
                environ=self.env,
                platform="darwin",
                command_runner=mutating_runner,
            )
        self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
        self.assertIn("postcheck", err.getvalue())

    def test_proof_failure_still_runs_the_postcheck(self):
        completed = subprocess.CompletedProcess([], 1, stdout="[]", stderr="")
        with mock.patch.object(isolation, "run_in_sandbox", return_value=completed):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--sandbox", str(self.sandbox), "--check-only"],
                    environ=self.env,
                    platform="darwin",
                )
        self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
        self.assertIn("postcheck", out.getvalue())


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