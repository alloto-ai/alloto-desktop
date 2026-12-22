"""Real temporary-git regression tests for the reviewed-SHA/main-ancestry guard.

Each test builds a throwaway repository with local commits and a synthetic
``refs/remotes/origin/main``; nothing here touches the network, builds, signs,
mounts, or reads a secret. The exact helper the signing workflow invokes is run
as a subprocess so a main tip that advanced after dispatch still passes while a
non-ancestor, a missing object or ref, shallow history, or an unreadable
repository fails closed.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIGNING_DIR = HERE.parent
SCRIPT = SIGNING_DIR / "main_ancestry.py"


def clean_git_env(home: Path) -> dict:
    """Isolate commits from the developer's global git config and identity."""
    env = dict(os.environ)
    env.update({
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Ancestry Test",
        "GIT_AUTHOR_EMAIL": "ancestry@example.invalid",
        "GIT_COMMITTER_NAME": "Ancestry Test",
        "GIT_COMMITTER_EMAIL": "ancestry@example.invalid",
        "GIT_TERMINAL_PROMPT": "0",
    })
    return env


def git(repo: Path, *args: str, env: dict) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True, text=True, check=False, env=env,
    )
    if result.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {result.stderr}")
    return result.stdout.strip()


class MainAncestryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.env = clean_git_env(self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main", env=self.env)
        self.dispatch_sha = self.commit("reviewed dispatch")
        self.advanced_sha = self.commit("main advanced after dispatch")
        git(self.repo, "update-ref", "refs/remotes/origin/main",
            self.advanced_sha, env=self.env)

    def commit(self, message: str) -> str:
        git(self.repo, "commit", "-q", "--allow-empty", "-m", message, env=self.env)
        return git(self.repo, "rev-parse", "HEAD", env=self.env)

    def run_helper(self, reviewed_sha: str, *, repo: Path | None = None,
                   env: dict | None = None) -> subprocess.CompletedProcess:
        command = [sys.executable, "-B", str(SCRIPT),
                   "--reviewed-sha", reviewed_sha,
                   "--repo", str(repo if repo is not None else self.repo)]
        return subprocess.run(command, capture_output=True, text=True,
                              check=False, env=env or self.env)

    def test_already_reviewed_ancestor_passes_after_main_advances(self) -> None:
        # The dispatch SHA was main's tip; main has since advanced. The
        # reviewed commit stays checked out and is still the only code built.
        git(self.repo, "checkout", "-q", "--detach", self.dispatch_sha, env=self.env)
        result = self.run_helper(self.dispatch_sha)
        self.assertEqual(result.returncode, 0, result.stderr)
        document = json.loads(result.stdout)
        self.assertEqual(document["status"], "passed")
        self.assertEqual(document["ancestry"], "ancestor")
        self.assertEqual(document["reviewed_sha"], self.dispatch_sha)
        self.assertEqual(document["main_sha"], self.advanced_sha)
        self.assertEqual(document["main_ref"], "origin/main")
        self.assertFalse(document["shallow"])

    def test_current_tip_still_passes(self) -> None:
        result = self.run_helper(self.advanced_sha)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["reviewed_sha"], self.advanced_sha)

    def test_nonancestor_fails_closed(self) -> None:
        git(self.repo, "checkout", "-q", "-b", "side", self.dispatch_sha, env=self.env)
        side_sha = self.commit("unmerged side commit")
        result = self.run_helper(side_sha)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not an ancestor", result.stderr)

    def test_missing_reviewed_object_fails_closed(self) -> None:
        result = self.run_helper("a" * 40)
        self.assertEqual(result.returncode, 2)
        self.assertIn("could not resolve the reviewed SHA", result.stderr)

    def test_missing_main_ref_fails_closed(self) -> None:
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main", env=self.env)
        result = self.run_helper(self.dispatch_sha)
        self.assertEqual(result.returncode, 2)
        self.assertIn("could not resolve origin/main", result.stderr)

    def test_exact_remote_tracking_ref_wins_over_ambiguous_short_names(self) -> None:
        # A local branch and a tag named origin/main both point at an unmerged
        # side commit. A short "origin/main" lookup prefers the tag, so the
        # helper must read refs/remotes/origin/main only.
        git(self.repo, "checkout", "-q", "-b", "side",
            self.dispatch_sha, env=self.env)
        side_sha = self.commit("unmerged side commit")
        git(self.repo, "branch", "origin/main", side_sha, env=self.env)
        git(self.repo, "tag", "origin/main", side_sha, env=self.env)
        result = self.run_helper(self.dispatch_sha)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["main_sha"], self.advanced_sha)

    def test_missing_main_ref_does_not_fall_back_to_a_tag(self) -> None:
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main", env=self.env)
        git(self.repo, "tag", "origin/main", self.advanced_sha, env=self.env)
        result = self.run_helper(self.dispatch_sha)
        self.assertEqual(result.returncode, 2)
        self.assertIn("could not resolve origin/main", result.stderr)
        self.assertIn("refs/remotes/origin/main", result.stderr)

    def test_main_ref_must_point_directly_at_a_commit(self) -> None:
        git(self.repo, "tag", "-a", "annotated", "-m", "annotated", self.advanced_sha,
            env=self.env)
        tag_object = git(self.repo, "rev-parse", "refs/tags/annotated", env=self.env)
        git(self.repo, "update-ref", "refs/remotes/origin/main", tag_object, env=self.env)
        result = self.run_helper(self.dispatch_sha)
        self.assertEqual(result.returncode, 2)
        self.assertIn("directly at a commit", result.stderr)

    def test_shallow_history_fails_closed(self) -> None:
        shallow = self.tmp / "shallow"
        result = subprocess.run(
            ["git", "-c", "protocol.file.allow=always", "clone", "-q",
             "--depth", "1", f"file://{self.repo}", str(shallow)],
            capture_output=True, text=True, check=False, env=self.env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.run_helper(self.dispatch_sha, repo=shallow)
        self.assertEqual(result.returncode, 2)
        self.assertIn("shallow", result.stderr)

    def test_non_repository_fails_closed(self) -> None:
        plain = self.tmp / "plain"
        plain.mkdir()
        result = self.run_helper(self.dispatch_sha, repo=plain)
        self.assertEqual(result.returncode, 2)
        self.assertIn("git rev-parse failed", result.stderr)

    def test_symlinked_repository_fails_closed(self) -> None:
        link = self.tmp / "link"
        link.symlink_to(self.repo)
        result = self.run_helper(self.dispatch_sha, repo=link)
        self.assertEqual(result.returncode, 2)
        self.assertIn("real directory", result.stderr)

    def test_malformed_reviewed_sha_fails_closed(self) -> None:
        for value in ("A" * 40, "0" * 39, "", "g" * 40):
            with self.subTest(value=value):
                result = self.run_helper(value)
                self.assertEqual(result.returncode, 2)
                self.assertIn("--reviewed-sha", result.stderr)

    def test_git_invocation_error_fails_closed(self) -> None:
        env = dict(self.env)
        env["PATH"] = str(self.tmp / "no-tools")
        result = self.run_helper(self.dispatch_sha, env=env)
        self.assertEqual(result.returncode, 2)
        self.assertIn("could not run git", result.stderr)


if __name__ == "__main__":
    unittest.main()
