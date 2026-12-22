#!/usr/bin/env python3
"""Fail-closed ancestry proof for the reviewed macOS signing dispatch SHA.

The protected signing workflow is dispatched from ``main``, so ``GITHUB_SHA``
is the reviewed commit that was main's tip at dispatch time. Main may
legitimately advance while the unsigned build and the protected seal finish,
so the trusted requirement is that the reviewed commit is an *ancestor* of the
freshly fetched ``origin/main``, not that it still equals the moving tip.

This helper only reads the local git object database: it never fetches, uses
the network, builds, signs, or reads a secret. The workflow's checkout step
pins ``fetch-depth: 0`` so the complete history needed for the proof is
present; a shallow clone is refused rather than silently mis-proved. A
non-ancestor, a missing or unreadable reviewed object, a missing main ref, or
any git read error fails closed.

Exit codes: 0 proven, 2 refused.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import signing_contract as contract  # noqa: E402

MAIN_REF = "origin/main"
# The exact remote-tracking ref. A short "origin/main" is ambiguous: git
# prefers refs/tags/origin/main over the remote-tracking ref, so the trusted
# main commit is always read from this full ref name, never a tag or branch.
MAIN_REFNAME = "refs/remotes/origin/main"
SCHEMA = 1
KIND = "alloto-macos-signing-main-ancestry"


def fail(message: str) -> None:
    raise contract.GuardError(message)


def _git(repo: Path, *args: str) -> str:
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), *args],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        fail(f"could not run git: {exc}")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        last = detail[-1] if detail else f"exit {result.returncode}"
        fail(f"git {args[0]} failed: {last}")
    return result.stdout.strip()


def _commit(repo: Path, ref: str, label: str) -> str:
    try:
        value = _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}")
    except contract.GuardError:
        fail(f"could not resolve {label}")
    if contract.COMMIT_RE.fullmatch(value) is None:
        fail(f"{label} did not resolve to a full commit SHA")
    return value


def _main_commit(repo: Path) -> str:
    """Resolve the exact remote-tracking main ref, never a tag or short name."""
    try:
        value = _git(repo, "show-ref", "--verify", "--hash", MAIN_REFNAME)
    except contract.GuardError:
        fail(f"could not resolve {MAIN_REF} ({MAIN_REFNAME})")
    if contract.COMMIT_RE.fullmatch(value) is None:
        fail(f"{MAIN_REF} did not resolve to a full commit SHA")
    # A ref that points at a tag object peels to a different commit; only a
    # direct branch commit is accepted.
    try:
        commit = _git(repo, "rev-parse", "--verify", f"{value}^{{commit}}")
    except contract.GuardError:
        fail(f"{MAIN_REF} does not point at a commit")
    if commit != value:
        fail(f"{MAIN_REF} does not point directly at a commit")
    return value


def prove_ancestry(repo: Path, reviewed_sha: str) -> dict:
    """Return the proven ancestry record or raise ``GuardError``."""
    repo = Path(repo)
    if repo.is_symlink() or not repo.is_dir():
        fail(f"--repo must be a real directory: {repo}")
    if contract.COMMIT_RE.fullmatch(reviewed_sha or "") is None:
        fail("--reviewed-sha must be a full lowercase 40- or 64-character commit SHA")
    if _git(repo, "rev-parse", "--is-shallow-repository") != "false":
        fail("the git history is shallow; fetch-depth: 0 is required to prove ancestry")
    main_sha = _main_commit(repo)
    # Resolving the reviewed object also proves it is present in the fetched
    # trusted history; a missing object or read/fetch error fails closed.
    reviewed = _commit(repo, reviewed_sha, "the reviewed SHA")
    if reviewed != reviewed_sha:
        fail("the reviewed SHA does not resolve to itself as a commit")
    result = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", reviewed, main_sha],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 1:
        fail(f"the reviewed SHA {reviewed} is not an ancestor of {MAIN_REF} ({main_sha})")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip().splitlines()
        fail("could not prove ancestry: "
             + (detail[-1] if detail else f"git exit {result.returncode}"))
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "status": "passed",
        "ancestry": "ancestor",
        "main_ref": MAIN_REF,
        "main_sha": main_sha,
        "reviewed_sha": reviewed,
        "shallow": False,
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", type=Path, default=Path("."),
                        help="checkout to read (default: the current directory)")
    parser.add_argument("--reviewed-sha", required=True,
                        help="independently reviewed dispatch commit SHA")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        print(json.dumps(prove_ancestry(args.repo, args.reviewed_sha),
                         indent=2, sort_keys=True))
        return 0
    except contract.GuardError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("FAIL: the main-ancestry proof did not complete", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
