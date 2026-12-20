"""Synthetic tests for the trusted hosted runner preflight.

These tests create no OS accounts, run no sudo, use no real HOME or candidate
code, and dispatch no workflow.  They exercise the reviewed pins, sandbox
profile, lock verification, launch refusal and process-observer parsing with
temporary synthetic paths only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


preflight = load_module("d1_runner_preflight", HERE / "d1_runner_preflight.py")


class PinTests(unittest.TestCase):
    def test_toolchain_and_dependency_pins_are_exact(self):
        self.assertEqual(preflight.RUST_TOOLCHAIN, "1.100.1")
        self.assertRegex(preflight.RUSTC_COMMIT, r"^[0-9a-f]{40}$")
        self.assertRegex(preflight.CARGO_COMMIT, r"^[0-9a-f]{40}$")
        self.assertEqual(preflight.HOST_TRIPLE, "aarch64-apple-darwin")
        self.assertIn("/archive/1.29.3/aarch64-apple-darwin/rustup-init", preflight.RUSTUP_INIT_URL)
        self.assertEqual(len(preflight.RUSTUP_INIT_SHA256), 64)
        self.assertEqual(preflight.REGISTRY_NAME, "cfg-if")
        self.assertEqual(preflight.REGISTRY_VERSION, "1.0.0")
        self.assertEqual(len(preflight.REGISTRY_CHECKSUM), 64)
        self.assertRegex(preflight.GIT_FIXTURE_COMMIT, r"^[0-9a-f]{40}$")
        self.assertRegex(preflight.GIT_FIXTURE_TREE, r"^[0-9a-f]{40}$")

    def test_reviewed_fixture_sources_match_their_hashes(self):
        hashes = preflight.verify_fixture_sources(
            HERE / "fixtures" / "preflight"
        )
        self.assertEqual(hashes, preflight.FIXTURE_FILES)

    def test_fixture_hash_detects_changed_source(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            shutil.copytree(HERE / "fixtures" / "preflight", root / "fixtures")
            target = root / "fixtures" / "src" / "main.rs"
            target.write_text("changed\n", encoding="utf-8")
            with self.assertRaises(preflight.legacy.GuardFailed):
                preflight.verify_fixture_sources(root / "fixtures")


class GitPinTests(unittest.TestCase):
    def test_deterministic_git_fixture_matches_reviewed_commit_and_tree(self):
        git = shutil.which("git")
        if not git:
            self.skipTest("git is not available")
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            source = root / "source"
            shutil.copytree(HERE / "fixtures" / "preflight" / "git-dep", source)
            for path in (source / "Cargo.toml", source / "src" / "lib.rs"):
                path.chmod(0o644)
            env = {
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "HOME": str(root),
                "LANG": "C",
                "LC_ALL": "C",
                "GIT_CONFIG_GLOBAL": "/dev/null",
                "GIT_CONFIG_SYSTEM": "/dev/null",
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_DEFAULT_HASH": "sha1",
                "GIT_AUTHOR_NAME": "Alloto Preflight",
                "GIT_AUTHOR_EMAIL": "preflight@example.invalid",
                "GIT_COMMITTER_NAME": "Alloto Preflight",
                "GIT_COMMITTER_EMAIL": "preflight@example.invalid",
                "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
                "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
            }

            def run(*args: str) -> str:
                result = subprocess.run(
                    [git, *args],
                    cwd=source,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=60,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()

            run("init", "-q", "-b", "main", "--object-format=sha1")
            run("add", "Cargo.toml", "src/lib.rs")
            run("commit", "-q", "-m", "fixture v1")
            self.assertEqual(run("rev-parse", "HEAD"), preflight.GIT_FIXTURE_COMMIT)
            self.assertEqual(
                run("rev-parse", "HEAD^{tree}"), preflight.GIT_FIXTURE_TREE
            )
            self.assertEqual(run("status", "--porcelain"), "")


class LaunchAndReportTests(unittest.TestCase):
    def environ(self, **overrides) -> dict[str, str]:
        document = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                "alloto-ai/alloto-desktop/.github/workflows/"
                "d1-runner-preflight.yml@refs/heads/main"
            ),
            "GITHUB_SHA": "a" * 40,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
        }
        document.update(overrides)
        return document

    def test_exact_main_only_hosted_launch_is_accepted(self):
        provenance = preflight.validate_trusted_launch(
            self.environ(), platform="darwin", euid=0
        )
        self.assertEqual(provenance["ref"], "refs/heads/main")
        self.assertEqual(provenance["repository"], "alloto-ai/alloto-desktop")
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_other_platforms_refs_events_repositories_and_users_are_refused(self):
        for kwargs in (
            {"platform": "linux", "euid": 0},
            {"platform": "win32", "euid": 0},
            {"platform": "darwin", "euid": 501},
        ):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(preflight.legacy.IsolationUnavailable):
                    preflight.validate_trusted_launch(
                        self.environ(), **kwargs
                    )
        for overrides in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_WORKFLOW_REF": "other/repo/.github/workflows/x.yml@refs/heads/main"},
            {"GITHUB_SHA": "short"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_ACTIONS": "false"},
            {"RUNNER_ENVIRONMENT": "self-hosted"},
            {"RUNNER_OS": "Linux"},
            {"RUNNER_ARCH": "X64"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.legacy.IsolationUnavailable):
                    preflight.validate_trusted_launch(
                        self.environ(**overrides), platform="darwin", euid=0
                    )

    def test_closed_launch_precedes_filesystem_work_and_prints_a_report(self):
        out = io.StringIO()
        with (
            contextlib.redirect_stdout(out),
            mock.patch.object(preflight, "tempfile") as temporary,
            mock.patch.object(preflight, "prepare_protected") as protected,
        ):
            code = preflight.main(
                [], platform="linux", euid=0, environ={}
            )
        self.assertEqual(code, preflight.EXIT_ISOLATION_UNAVAILABLE)
        temporary.mkdtemp.assert_not_called()
        protected.assert_not_called()
        report = json.loads(out.getvalue())
        self.assertEqual(report["status"], "refused")
        self.assertEqual(report["stage"], "launch")
        self.assertEqual(report["cancellation"]["status"], "unproved")
        self.assertEqual(
            report["alloto_dependency_closure"]["status"], "unproved"
        )
        self.assertFalse(report["provenance"]["candidate_code_executed"])


class ProfileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="alloto-preflight-profile-")).resolve()
        self.addCleanup(lambda: shutil.rmtree(self.tmp, ignore_errors=True))
        self.base = self.tmp / "base"
        self.base.mkdir()
        self.protected = self.base / "protected"
        self.protected.mkdir()

    def test_profile_denies_network_and_every_write_outside_the_tree(self):
        profile = preflight.sandbox_profile(
            writable_root=self.base, protected_root=self.protected
        )
        self.assertIn("(deny network*)", profile)
        self.assertIn("(deny file-write*)", profile)
        self.assertIn(
            f'(allow file-write* (subpath "{self.base}"))', profile
        )
        self.assertIn(
            f'(deny file-read* (subpath "{self.protected}"))', profile
        )
        self.assertIn(
            f'(deny file-write* (subpath "{self.protected}"))', profile
        )
        self.assertIn('(deny file-read* (subpath "/Users"))', profile)
        self.assertNotIn('(allow file-write* (subpath "/"))', profile)
        self.assertLess(
            profile.index("(allow default)"), profile.index("(deny file-write*)")
        )
        self.assertLess(
            profile.index("(deny file-write*)"),
            profile.index(f'(allow file-write* (subpath "{self.base}"))'),
        )


class LockTests(unittest.TestCase):
    def lock(self, *, checksum: str | None = None, source: str | None = None,
             extra: bool = False) -> str:
        checksum = checksum or preflight.REGISTRY_CHECKSUM
        source = source or (
            f"git+file:///tmp/git?rev={preflight.GIT_FIXTURE_COMMIT}"
            f"#{preflight.GIT_FIXTURE_COMMIT}"
        )
        extra_block = (
            '\n[[package]]\nname = "extra"\nversion = "0.1.0"\n'
            if extra else ""
        )
        return f"""version = 4

[[package]]
name = "alloto-preflight-fixture"
version = "0.1.0"
dependencies = [
 "alloto-preflight-git",
 "cfg-if",
]

[[package]]
name = "alloto-preflight-git"
version = "0.1.0"
source = "{source}"

[[package]]
name = "cfg-if"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{checksum}"
{extra_block}"""

    def test_exact_registry_checksum_and_git_revision_are_accepted(self):
        document = preflight.verify_lock_document(
            self.lock(), git_url="file:///tmp/git"
        )
        self.assertEqual(document["registry_checksum"], preflight.REGISTRY_CHECKSUM)
        self.assertEqual(document["git_commit"], preflight.GIT_FIXTURE_COMMIT)

    def test_wrong_checksum_git_revision_or_extra_package_is_refused(self):
        cases = (
            self.lock(checksum="0" * 64),
            self.lock(source=f"git+file:///tmp/git?rev={'0' * 40}#{'0' * 40}"),
            self.lock(extra=True),
        )
        for text in cases:
            with self.subTest(text=text[-80:]):
                with self.assertRaises(preflight.legacy.GuardFailed):
                    preflight.verify_lock_document(text, git_url="file:///tmp/git")


class RenderTests(unittest.TestCase):
    def test_template_placeholders_are_replaced_exactly_once(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            template = root / "Cargo.toml.in"
            template.write_text(
                'git = "@GIT_URL@", rev = "@GIT_REV@"\n', encoding="utf-8"
            )
            destination = root / "Cargo.toml"
            digest = preflight.render_fixture(
                template=template, git_url="file:///synthetic", destination=destination
            )
            text = destination.read_text(encoding="utf-8")
            self.assertEqual(
                text, f'git = "file:///synthetic", rev = "{preflight.GIT_FIXTURE_COMMIT}"\n'
            )
            self.assertEqual(len(digest), 64)
            template.write_text("no placeholder\n", encoding="utf-8")
            with self.assertRaises(preflight.legacy.GuardFailed):
                preflight.render_fixture(
                    template=template,
                    git_url="file:///synthetic",
                    destination=destination,
                )


class ProcessObserverTests(unittest.TestCase):
    def test_ps_rows_are_parsed_and_filtered_by_uid(self):
        text = (
            "  10     1   501 10 S\n"
            "  11    10   502 10 R\n"
            "not a row\n"
        )
        rows = preflight.parse_ps_rows(text)
        self.assertEqual(rows, [
            {"pid": 10, "ppid": 1, "uid": 501, "pgid": 10, "stat": "S"},
            {"pid": 11, "ppid": 10, "uid": 502, "pgid": 10, "stat": "R"},
        ])
        self.assertEqual(preflight.summarize_processes(rows), [
            {"pid": 10, "ppid": 1, "uid": 501, "pgid": 10},
            {"pid": 11, "ppid": 10, "uid": 502, "pgid": 10},
        ])

    @unittest.skipIf(os.name == "nt", "POSIX process groups are required")
    def test_trusted_parent_terminates_a_spawned_session(self):
        child = subprocess.Popen(
            ["/bin/sleep", "30"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        try:
            cleared = preflight.terminate_process_group(
                child.pid, {os.getuid()}
            )
            self.assertTrue(cleared)
            child.wait(timeout=5)
            self.assertIsNotNone(child.poll())
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)

    def test_process_exists_uses_the_trusted_observer(self):
        self.assertTrue(preflight.process_exists(os.getpid()))
        self.assertFalse(preflight.process_exists(2**31 - 1))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-runner-preflight.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in ("pull_request:", "pull_request_target:", "push:", "schedule:"):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_is_fresh_pinned_and_does_not_cache(self):
        self.assertIn("runs-on: macos-15", self.active)
        self.assertNotIn("-latest", self.active)
        self.assertIn("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", self.active)
        for forbidden in (
            "actions/cache",
            "Swatinem/rust-cache",
            "cache:",
            "if: always()",
            "continue-on-error",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_does_not_enable_the_candidate_gate_or_accept_candidate(self):
        for forbidden in (
            "d1-isolation",
            "d1_hosted_isolation.py",
            "d1_trusted_pins.json",
            "candidate_sha",
            "candidate-archive",
            "refs/pull/",
            "crates/alloto",
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("scripts/tests/d1_runner_preflight.py", self.active)

    def test_workflow_uses_no_secrets_external_service_or_deploy(self):
        self.assertIn("permissions:", self.active)
        self.assertIn("contents: read", self.active)
        for forbidden in (
            "secrets.",
            "contents: write",
            "curl ",
            "wget ",
            "git push",
            "gh pr",
            "api.alloto.ai",
        ):
            self.assertNotIn(forbidden, self.active)


class ScriptBoundaryTests(unittest.TestCase):
    def test_script_has_no_candidate_gate_or_permissive_write_profile(self):
        text = (HERE / "d1_runner_preflight.py").read_text(encoding="utf-8")
        for forbidden in (
            "d1_trusted_pins",
            "HOSTED_EXECUTION_PROVED",
            "candidate_archive",
            "refs/pull/",
            "allow file-write* (subpath \"/\")",
        ):
            self.assertNotIn(forbidden, text)
        self.assertIn('(deny file-write*)', text)
        self.assertIn('(deny network*)', text)
        self.assertIn("start_new_session=True", text)


if __name__ == "__main__":
    unittest.main()