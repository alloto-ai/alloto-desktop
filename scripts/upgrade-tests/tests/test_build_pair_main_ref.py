"""Inert temp-Git tests for build_pair's exact trusted-main ref.

The trusted build source is ``refs/remotes/origin/main``, never the ambiguous
short name ``origin/main`` (which prefers a tag). Each test builds a throwaway
repository with local commits; nothing here packages, signs, mounts, installs,
or launches anything, and no network is used.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "macos-overlay"))

import build_pair  # noqa: E402


def clean_git_env(home: Path) -> dict:
    """Isolate commits from the developer's global git config and identity."""
    env = dict(os.environ)
    env.update({
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_AUTHOR_NAME": "Build Pair Test",
        "GIT_AUTHOR_EMAIL": "build-pair@example.invalid",
        "GIT_COMMITTER_NAME": "Build Pair Test",
        "GIT_COMMITTER_EMAIL": "build-pair@example.invalid",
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


class MainRefTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.env = clean_git_env(self.tmp)
        self.repo = self.tmp / "repo"
        self.repo.mkdir()
        git(self.repo, "init", "-q", "-b", "main", env=self.env)
        self.reviewed_sha = self.commit("reviewed build source")
        self.advanced_sha = self.commit("main advanced after startup")
        git(self.repo, "update-ref", "refs/remotes/origin/main", self.advanced_sha,
            env=self.env)

    def commit(self, message: str) -> str:
        git(self.repo, "commit", "-q", "--allow-empty", "-m", message, env=self.env)
        return git(self.repo, "rev-parse", "HEAD", env=self.env)

    def test_exact_remote_tracking_ref_is_selected_over_decoys(self) -> None:
        git(self.repo, "checkout", "-q", "-b", "side",
            self.reviewed_sha, env=self.env)
        side_sha = self.commit("unmerged side commit")
        git(self.repo, "branch", "origin/main", side_sha, env=self.env)
        git(self.repo, "tag", "origin/main", side_sha, env=self.env)
        self.assertEqual(build_pair.main_commit(self.repo), self.advanced_sha)
        commit, subject = build_pair.resolve_main_commit(self.repo, self.reviewed_sha)
        self.assertEqual(commit, self.reviewed_sha)
        self.assertEqual(subject, "reviewed build source")

    def test_missing_remote_tracking_ref_does_not_fall_back_to_a_tag(self) -> None:
        git(self.repo, "update-ref", "-d", "refs/remotes/origin/main", env=self.env)
        git(self.repo, "tag", "origin/main", self.advanced_sha, env=self.env)
        with self.assertRaisesRegex(SystemExit, "refs/remotes/origin/main"):
            build_pair.main_commit(self.repo)
        with self.assertRaisesRegex(SystemExit, "refs/remotes/origin/main"):
            build_pair.resolve_main_commit(self.repo, self.reviewed_sha)

    def test_remote_ref_must_point_directly_at_a_commit(self) -> None:
        git(self.repo, "tag", "-a", "annotated", "-m", "annotated", self.advanced_sha,
            env=self.env)
        tag_object = git(self.repo, "rev-parse", "refs/tags/annotated", env=self.env)
        git(self.repo, "update-ref", "refs/remotes/origin/main", tag_object, env=self.env)
        with self.assertRaisesRegex(SystemExit, "directly at a commit"):
            build_pair.main_commit(self.repo)

    def test_unmerged_commit_is_still_refused(self) -> None:
        git(self.repo, "checkout", "-q", "-b", "side",
            self.reviewed_sha, env=self.env)
        side_sha = self.commit("unmerged side commit")
        with self.assertRaisesRegex(SystemExit, "not an ancestor"):
            build_pair.resolve_main_commit(self.repo, side_sha)


if __name__ == "__main__":
    unittest.main()
