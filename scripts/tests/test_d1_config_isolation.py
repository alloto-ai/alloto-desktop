"""Tests for the D1 config-write isolation wrapper.

The wrapper itself never writes to a real client config path. The sandbox
integration tests use a fake "real" home tree under a temporary directory, so
this suite is safe on a developer machine with real client credentials.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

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
        "OneDrive": str(tmp / "win-home" / "OneDrive"),
        "XDG_CONFIG_HOME": str(tmp / "xdg" / "config"),
        "XDG_DATA_HOME": str(tmp / "xdg" / "data"),
        "XDG_STATE_HOME": str(tmp / "xdg" / "state"),
        "XDG_CACHE_HOME": str(tmp / "xdg" / "cache"),
        "CODEX_HOME": str(tmp / "win-home" / ".codex"),
        "CLAUDE_CONFIG_DIR": str(tmp / "win-home" / ".claude"),
    }


class RootsTests(unittest.TestCase):
    def test_posix_roots_follow_home_and_xdg(self):
        env = fake_roots(Path("/tmp/example"))
        roots = isolation.real_roots(env, platform="posix")
        self.assertEqual(Path(env["HOME"]), roots[0])
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME"):
            self.assertIn(Path(env[key]), roots)

    def test_windows_roots_include_known_folders_and_onedrive(self):
        env = fake_roots(Path("C:/example"))
        roots = isolation.real_roots(env, platform="nt")
        for key in ("USERPROFILE", "APPDATA", "LOCALAPPDATA", "OneDrive"):
            self.assertIn(Path(env[key]), roots)

    def test_roots_are_deduplicated_and_resolved(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            home = tmp / "home"
            home.mkdir()
            link = tmp / "link"
            try:
                os.symlink(home, link, target_is_directory=True)
            except (OSError, NotImplementedError):
                self.skipTest("this platform cannot create directory symlinks")
            roots = isolation.real_roots(
                {"HOME": str(home), "XDG_CONFIG_HOME": str(link)}, platform="posix"
            )
            self.assertEqual(roots[0], home.resolve())
            self.assertEqual(len(roots), len(set(roots)))

    def test_windows_candidates_cover_roaming_and_local_client_dirs(self):
        env = fake_roots(Path("C:/example"))
        candidates = isolation.config_candidates(
            isolation.real_roots(env, platform="nt"), env, platform="nt"
        )
        appdata = Path(env["APPDATA"])
        local = Path(env["LOCALAPPDATA"])
        user = Path(env["USERPROFILE"])
        for path in (
            user / ".claude",
            user / ".claude.json",
            user / ".codex",
            appdata / "Claude",
            local / "Claude",
            appdata / "Code",
            appdata / "Cursor",
            appdata / "CherryStudio",
        ):
            self.assertIn(path, candidates)
        for path in candidates:
            text = str(path)
            self.assertNotIn("/Library/Application Support", text)


class EnvironmentTests(unittest.TestCase):
    def test_isolate_env_redirects_every_config_root(self):
        with tempfile.TemporaryDirectory() as raw:
            sandbox = Path(raw) / "sandbox"
            isolation.prepare_sandbox(sandbox)
            env = isolation.isolate_env(
                {"HOME": "/real/home", "PATH": "/usr/bin", "CARGO_HOME": "/real/cargo"},
                sandbox,
                platform="posix",
            )
            self.assertEqual(env["PATH"], "/usr/bin")
            self.assertEqual(env["CARGO_HOME"], "/real/cargo")
            for key in isolation.ISOLATED_KEYS:
                self.assertIn(key, env)
                self.assertTrue(env[key].startswith(str(sandbox)), key)
            self.assertNotEqual(env["HOME"], "/real/home")

    def test_isolate_env_creates_the_directories_it_names(self):
        with tempfile.TemporaryDirectory() as raw:
            sandbox = Path(raw) / "sandbox"
            isolation.prepare_sandbox(sandbox)
            env = isolation.isolate_env({}, sandbox, platform="posix")
            for key in isolation.ISOLATED_KEYS:
                self.assertTrue(Path(env[key]).is_dir(), key)


class ProfileTests(unittest.TestCase):
    def test_profile_denies_before_allowing_specific_roots(self):
        profile = isolation.seatbelt_profile(["/real/home"], ["/tmp/sandbox"])
        self.assertLess(profile.index("(deny file-write*"), profile.index("(allow file-write*"))
        self.assertIn('(subpath "/real/home")', profile)
        self.assertIn('(subpath "/tmp/sandbox")', profile)

    def test_profile_escapes_quotes_and_backslashes(self):
        profile = isolation.seatbelt_profile(['/odd/"quoted"\\path'], ["/tmp/sandbox"])
        self.assertIn(r'/odd/\"quoted\"\\path', profile)
        self.assertNotIn('/odd/"quoted"', profile)

    def test_nearest_existing_target_walks_up_to_an_existing_parent(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "home" / ".claude").mkdir(parents=True)
            self.assertEqual(
                isolation.nearest_existing(root / "home" / ".claude" / "settings.json"),
                root / "home" / ".claude",
            )
            self.assertEqual(
                isolation.nearest_existing(root / "missing" / "deeper"), root
            )

    def test_proof_targets_are_unique(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            (root / "home" / ".claude").mkdir(parents=True)
            targets = isolation.proof_targets(
                [root / "home" / ".claude" / "a.json", root / "home" / ".claude" / "b.json"]
            )
            self.assertEqual(targets, [root / "home" / ".claude"])

    def test_proof_targets_use_a_parent_directory_for_an_existing_file(self):
        with tempfile.TemporaryDirectory() as raw:
            home = Path(raw)
            candidate = home / ".claude.json"
            candidate.write_text("{}", encoding="utf-8")
            self.assertEqual(isolation.proof_targets([candidate], [home]), [home])

    def test_proof_targets_ignore_an_absent_root_outside_the_denied_tree(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            home = root / "home"
            home.mkdir()
            absent_xdg = root / "xdg" / "config"
            targets = isolation.proof_targets(
                [home / ".claude" / "settings.json", absent_xdg / "opencode" / "x"],
                [home, absent_xdg],
            )
            self.assertEqual(targets, [home])


class SnapshotTests(unittest.TestCase):
    def test_snapshot_records_metadata_not_contents(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            target = root / ".claude"
            target.mkdir()
            (target / "secret.json").write_text('{"token": "canary"}', encoding="utf-8")
            entries = isolation.snapshot([target])
            flat = repr(entries)
            self.assertIn("secret.json", flat)
            self.assertNotIn("canary", flat)

    def test_snapshot_records_a_config_file_candidate(self):
        with tempfile.TemporaryDirectory() as raw:
            candidate = Path(raw) / ".claude.json"
            candidate.write_text("{}", encoding="utf-8")
            entries = isolation.snapshot([candidate])
            self.assertEqual(entries[0][1], "file")

    def test_verify_unchanged_reports_a_mutation(self):
        before = isolation.snapshot([Path("/does/not/exist")])
        self.assertEqual(isolation.verify_unchanged(before, before), [])
        after = before + [(("/does/not/exist", 1, 0)), ]
        self.assertTrue(isolation.verify_unchanged(before, after))


class FailClosedTests(unittest.TestCase):
    def run_main(self, argv, environ):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(argv, environ=environ, platform="nt")
        return code, out.getvalue(), err.getvalue()

    def test_windows_refuses_before_running_the_command(self):
        with tempfile.TemporaryDirectory() as raw:
            marker = Path(raw) / "ran"
            code, out, err = self.run_main(
                ["--", sys.executable, "-c", f"open({str(marker)!r}, 'w').close()"],
                fake_roots(Path(raw)),
            )
            self.assertEqual(code, isolation.EXIT_ISOLATION_UNAVAILABLE)
            self.assertFalse(marker.exists())
            self.assertIn("BLOCKED", err)
            self.assertIn("Windows", err)

    def test_linux_without_a_proven_backend_refuses(self):
        env = fake_roots(Path("/tmp/example"))
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = isolation.main(["--check-only"], environ=env, platform="linux")
        self.assertEqual(code, isolation.EXIT_ISOLATION_UNAVAILABLE)
        self.assertIn("BLOCKED", err.getvalue())


@unittest.skipUnless(
    sys.platform == "darwin" and shutil.which("sandbox-exec"),
    "requires the macOS seatbelt sandbox",
)
class SeatbeltIntegrationTests(unittest.TestCase):
    def test_wrapper_proves_denial_on_a_fake_real_home_then_runs(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            real_config = Path(env["HOME"]) / ".claude"
            real_config.mkdir(parents=True)
            (real_config / "existing.json").write_text("{}", encoding="utf-8")
            sandbox = tmp / "sandbox"
            marker = sandbox / "command-ran"
            script = (
                "import os, pathlib; "
                f"pathlib.Path({str(marker)!r}).write_text('ok'); "
                "os.environ['HOME']"
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--sandbox", str(sandbox), "--", sys.executable, "-c", script],
                    environ=env,
                    platform="darwin",
                )
            self.assertEqual(code, 0, err.getvalue())
            self.assertTrue(marker.exists())
            self.assertEqual(
                sorted(p.name for p in real_config.iterdir()), ["existing.json"]
            )
            self.assertIn("denied", out.getvalue())

    def test_wrapper_command_cannot_write_the_real_config_path(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            real_config = Path(env["HOME"]) / ".claude"
            real_config.mkdir(parents=True)
            command = "\n".join(
                [
                    "import pathlib, sys",
                    "try:",
                    f"    pathlib.Path({str(real_config / 'escaped.json')!r}).write_text('x')",
                    "except PermissionError:",
                    "    sys.exit(7)",
                    "sys.exit(0)",
                ]
            )
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--", sys.executable, "-c", command], environ=env, platform="darwin"
                )
            self.assertEqual(code, 7, "a forbidden write must fail loudly")
            self.assertFalse((real_config / "escaped.json").exists())
            self.assertIn("command exited with status 7", err.getvalue())

    def test_refuses_a_sandbox_inside_a_real_config_root(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            real_config = Path(env["HOME"]) / ".claude"
            real_config.mkdir(parents=True)
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--sandbox", str(real_config / "sandbox"), "--check-only"],
                    environ=env,
                    platform="darwin",
                )
            self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
            self.assertIn("inside a real config root", err.getvalue())

    def test_postcheck_fails_when_the_real_config_changes(self):
        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            env = fake_roots(tmp)
            real_config = Path(env["HOME"]) / ".claude"
            real_config.mkdir(parents=True)
            escaped = real_config / "escaped.json"

            def mutating_runner(argv, **kwargs):
                escaped.write_text("x", encoding="utf-8")
                return 0

            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = isolation.main(
                    ["--", "ignored"],
                    environ=env,
                    platform="darwin",
                    command_runner=mutating_runner,
                )
            self.assertEqual(code, isolation.EXIT_GUARD_FAILED)
            self.assertIn("FAILED", err.getvalue())
            self.assertIn("postcheck", err.getvalue())


if __name__ == "__main__":
    unittest.main()