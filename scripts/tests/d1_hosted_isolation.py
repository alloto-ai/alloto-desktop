#!/usr/bin/env python3
"""Hosted-proof runner for the isolated D1 config mutation suite.

The #22 wrapper (``d1_config_isolation.py``) remains the local/default guard and
keeps its failure semantics.  On some hosted macOS images its policy query
cannot distinguish a fresh create from a lookup failure, so it correctly
refuses to run a command.  This runner is the independent hosted boundary for
that case.  It does not replace or weaken the wrapper and it never launches a
candidate under the provisioner account.

The workflow that calls this file is dispatch-only from ``main``.  It pins the
exact reviewed same-repository ``#17`` commit and records git provenance before
any candidate source is built.  This script, which is reviewed on ``main``:

1. requires root only for the provisioning phase and refuses everywhere except
   macOS; it creates two throw-away non-admin OS identities (build and test);
2. gives each identity its own directory, denies the real runner home to every
   candidate process, and starts candidate build/test commands only through
   ``sudo -u`` with a cleared environment (no tokens, agent, proxy or real HOME);
3. keeps a sealed, root-owned synthetic account home plus a distinct writable
   scratch, checks canonical paths and ordinary ownership/modes, and proves
   scratch read/write/fresh-create success against protected open-read,
   open-write and fresh-create denial using actual OS permission checks;
4. takes a metadata-and-content snapshot of only the synthetic protected tree
   before the proof/build/test phases and verifies it again in ``finally`` even
   when a phase fails;
5. builds with ``cargo test ... --no-run --message-format=json``, accepts
   exactly one ``alloto-core`` ``profile.test`` compiler artifact, validates its
   path inside the owned tree, stages that exact executable outside the real
   HOME, lists and runs the ignored ``setup::`` tests in the same isolation, and
   requires the unique 21-test baseline (``execute`` 16, ``fsops`` 3,
   ``store`` 2) with zero failures and zero refusals;
6. executes the file-only suite under an OS-enforced deny-all network profile.
   The suite is never opted into (``ALLOTO_ISOLATED_MUTATION_TESTS=1``) until
   every boundary proof above has passed.  Loopback client verification belongs
   to B and is not attempted here.

Exit codes: ``0`` proved and ran, ``2`` unavailable/refused before a command,
``3`` isolation proof or postcheck failed, ``4`` build/list/test contract
failure.  Refusal is always preferable to fabricating a pass.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import secrets
import select
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

EXIT_OK = 0
EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3
EXIT_TEST_CONTRACT_FAILED = 4

# These are documentation/test constants only.  A live dispatch must select an
# exact SHA from scripts/tests/d1_trusted_pins.json; the workflow does not
# hard-code a candidate, so a PR cannot silently become trusted by moving its
# head.  The current approved #17 merge preserves the reviewed guards.
REVIEWED_BASE_SHA = "45d1ad449cb70e2d22b337dd70e136a7d6499c9153a0cb3e2f6baa74ef50577c"
CURRENT_APPROVED_SHA = "29b0da0eaec2f9177f76c065824d04221b5f6441a88384ae5c9eb42087afed13"
CANDIDATE_REF = "refs/pull/17/head"
CANDIDATE_REPOSITORY = "alloto-ai/alloto-desktop"
CANDIDATE_ORIGINS = {
    "https://github.com/alloto-ai/alloto-desktop",
    "https://github.com/alloto-ai/alloto-desktop.git",
}
APPROVED_HOSTED_LAUNCH = "github-hosted-macos-15"
EXPECTED_MACOS_BASELINE = 21

MAX_BUILD_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_FETCH_OUTPUT_BYTES = 16 * 1024 * 1024
MAX_TEST_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_HELPER_OUTPUT_BYTES = 1024 * 1024
MAX_ARTIFACT_BYTES = 256 * 1024 * 1024
MAX_ARCHIVE_BYTES = 2 * 1024 * 1024 * 1024

EXPECTED_TESTS = (
    "setup::execute::tests::configure_and_undo_claude_code_preserves_other_keys",
    "setup::execute::tests::undo_preserves_later_user_edits_and_only_reverts_managed_settings",
    "setup::execute::tests::undo_stops_without_writing_when_a_managed_setting_changed",
    "setup::execute::tests::codex_moves_auth_without_reading_it",
    "setup::execute::tests::reconfiguring_codex_keeps_the_original_official_auth",
    "setup::execute::tests::reconfiguring_without_official_auth_does_not_invent_one",
    "setup::execute::tests::new_auth_file_is_owner_private",
    "setup::execute::tests::recovery_finalizes_only_the_fully_written_state",
    "setup::execute::tests::recovery_aborts_when_nothing_was_written",
    "setup::execute::tests::recovery_refuses_an_unknown_partial_state",
    "setup::execute::tests::recovery_finalizes_a_merged_undo_with_its_actual_hash",
    "setup::execute::tests::recovery_rolls_back_an_undo_that_did_not_write_its_files",
    "setup::execute::tests::recovery_restores_bytes_displaced_before_a_crash",
    "setup::execute::tests::recovery_drops_only_an_incomplete_trailing_append",
    "setup::execute::tests::a_symlinked_config_file_is_rejected_without_touching_outside_bytes",
    "setup::execute::tests::a_wsl_target_is_a_structured_error_without_native_fallback",
    "setup::fsops::tests::displacement_preserves_and_verifies_bytes_without_overwrite",
    "setup::fsops::tests::a_changed_file_is_never_overwritten_by_a_stale_expected_hash",
    "setup::fsops::tests::a_completed_replacement_keeps_saves_made_through_an_open_handle",
    "setup::store::tests::undo_recovers_on_both_sides_of_archiving_the_active_record",
    "setup::store::tests::rollback_recreates_a_missing_target_only_from_its_verified_backup",
)
EXPECTED_COUNTS = {"execute": 16, "fsops": 3, "store": 2}

# This repository uses SHA-256 object names, so a full commit is 64 hex chars.
PINNED_CANDIDATE_PATTERN = re.compile(r"^[0-9a-f]{64}$")
TEST_NAME_PATTERN = re.compile(
    r"^setup::(execute|fsops|store)::tests::[a-z0-9_]+$"
)
LIST_LINE_PATTERN = re.compile(
    r"^setup::(execute|fsops|store)::tests::[a-z0-9_]+: test$"
)
RESULT_LINE_PATTERN = re.compile(
    r"^test (setup::[a-z0-9_:]+) \.\.\. (ok|FAILED|ignored)$"
)
RESULT_SUMMARY_PATTERN = re.compile(
    r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; "
    r"(\d+) ignored; (\d+) measured; (\d+) filtered out; finished in ([\d.]+)s$"
)

# Keep this list in lockstep with d1_config_isolation.ISOLATED_KEYS.  The
# hosted runner must redirect every variable the #22 wrapper redirects.
ISOLATED_KEYS = (
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_CACHE_HOME",
    "CODEX_HOME",
    "CLAUDE_CONFIG_DIR",
    "HERMES_HOME",
    "CLAUDE_DESKTOP_CONFIG_DIR",
    "TMPDIR",
    "TEMP",
    "TMP",
)
SANDBOX_SUBDIRS = {
    "HOME": "home",
    "USERPROFILE": "home",
    "APPDATA": "appdata",
    "LOCALAPPDATA": "localappdata",
    "XDG_CONFIG_HOME": "xdg/config",
    "XDG_DATA_HOME": "xdg/data",
    "XDG_STATE_HOME": "xdg/state",
    "XDG_CACHE_HOME": "xdg/cache",
    "CODEX_HOME": "home/.codex",
    "CLAUDE_CONFIG_DIR": "home/.claude",
    "HERMES_HOME": "home/.hermes",
    "CLAUDE_DESKTOP_CONFIG_DIR": "home/.claude-desktop",
    "TMPDIR": "tmp",
    "TEMP": "tmp",
    "TMP": "tmp",
}

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
DEFAULT_BASE_PARENT = Path("/private/var/tmp")
PROTECTED_CANARY = b'{"alloto":"synthetic-protected"}\n'
SYNTHETIC_PASSWORD_BYTES = 32
SUBPROCESS_TIMEOUT_SECONDS = 2400


class IsolationUnavailable(RuntimeError):
    """The host cannot supply the required isolated boundary."""


class GuardFailed(RuntimeError):
    """A canonical, permission, snapshot, or test-contract proof failed."""


@dataclass
class Identity:
    name: str
    uid: int
    gid: int
    account_home: Path
    work_home: Path
    tmp: Path
    cargo_home: Path | None = None


@dataclass(frozen=True)
class TestArtifact:
    executable: Path
    package_id: str
    manifest_path: Path
    src_path: Path


@dataclass
class CleanupJournal:
    user_names: list[str] = field(default_factory=list)
    paths: list[Path] = field(default_factory=list)

    def add_user(self, name: str) -> None:
        self.user_names.append(name)

    def add_path(self, path: Path) -> None:
        self.paths.append(path)

    def rollback(self) -> list[str]:
        errors: list[str] = []
        try:
            import pwd
        except ImportError:  # pragma: no cover - Windows
            pwd = None
        for name in reversed(self.user_names):
            try:
                cleanup_identity_name(name)
            except Exception as exc:  # pragma: no cover - defensive
                exists = True
                if pwd is not None:
                    try:
                        pwd.getpwnam(name)
                    except KeyError:
                        exists = False
                    except OSError:
                        pass
                if exists:
                    errors.append(f"delete user {name}: {type(exc).__name__}")
        for path in reversed(self.paths):
            try:
                if path.exists() or path.is_symlink():
                    shutil.rmtree(path, ignore_errors=False)
            except Exception as exc:
                errors.append(f"remove {path.name}: {type(exc).__name__}")
        return errors


@dataclass
class Report:
    started_at: str
    status: str = "running"
    stage: str = "start"
    reason: str = ""
    provenance: dict = field(default_factory=dict)
    pins: dict = field(default_factory=dict)
    pin_list_sha256: str = ""
    archive_sha256: str = ""
    build_sha256: str = ""
    staged_sha256: str = ""
    cargo_output_bytes: int = 0
    artifact_bytes: int = 0
    listed: int = 0
    test_names: list = field(default_factory=list)
    by_module: dict = field(default_factory=dict)
    passed: int = 0
    failed: int = 0
    ignored: int = 0
    failures: list = field(default_factory=list)
    blocked: list = field(default_factory=list)
    checks: dict = field(default_factory=dict)
    postcheck: dict = field(default_factory=dict)
    cleanup: dict = field(default_factory=dict)
    environment_keys: list = field(default_factory=list)

    def to_json(self) -> dict:
        return {
            "schema": 1,
            "started_at": self.started_at,
            "finished_at": current_timestamp(),
            "status": self.status,
            "stage": self.stage,
            "reason": self.reason,
            "provenance": self.provenance,
            "pins": self.pins,
            "pin_list_sha256": self.pin_list_sha256,
            "archive_sha256": self.archive_sha256,
            "isolation": {
                "kind": "fresh hosted macOS + two non-admin OS identities",
                "network": "OS-enforced deny-all for the file-only suite",
                "runner_home": "denied by the sandbox profile",
                "suite_opt_in": "set only after the boundary proof",
            },
            "build_artifact_sha256": self.build_sha256,
            "staged_executable_sha256": self.staged_sha256,
            "cargo_output_bytes": self.cargo_output_bytes,
            "artifact_bytes": self.artifact_bytes,
            "listed": self.listed,
            "test_names": self.test_names,
            "by_module": self.by_module,
            "passed": self.passed,
            "failed": self.failed,
            "ignored": self.ignored,
            "failures": self.failures,
            "blocked": self.blocked,
            "checks": self.checks,
            "postcheck": self.postcheck,
            "cleanup": self.cleanup,
            "environment_keys": self.environment_keys,
        }


def current_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()





def _canonical_chain(path: Path) -> list[tuple[Path, os.stat_result]]:
    path = Path(path)
    if (
        not path.is_absolute()
        or path.anchor == "//"
        or ".." in path.parts
        or any(ord(char) < 32 for char in str(path))
    ):
        raise GuardFailed(f"ambiguous path: {path!r}")
    chain: list[tuple[Path, os.stat_result]] = []
    components = [*reversed(path.parents), path]
    for component in components:
        try:
            info = component.lstat()
        except OSError as exc:
            raise GuardFailed(f"cannot inspect {component}: {exc}") from exc
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise GuardFailed(f"redirected path is refused: {component}")
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise GuardFailed(f"not a directory: {component}")
        chain.append((component, info))
    return chain


def canonical_existing(path: str | Path, *, kind: str | None = None) -> Path:
    """Return a symlink-free absolute path and prove its ordinary type."""
    original = Path(path)
    chain = _canonical_chain(original)
    info = chain[-1][1]
    actual = Path(os.path.realpath(str(original)))
    if actual != original:
        raise GuardFailed(f"path resolves elsewhere: {original} -> {actual}")
    if kind == "dir" and not stat.S_ISDIR(info.st_mode):
        raise GuardFailed(f"not a directory: {original}")
    if kind == "file" and not stat.S_ISREG(info.st_mode):
        raise GuardFailed(f"not a regular file: {original}")
    return original


def require_ordinary(
    path: Path,
    *,
    kind: str,
    uid: int,
    gid: int | None = None,
    mode: int | None = None,
) -> os.stat_result:
    info = canonical_existing(path, kind=kind).lstat()
    if info.st_uid != uid:
        raise GuardFailed(f"{path}: expected owner uid {uid}, got {info.st_uid}")
    if gid is not None and info.st_gid != gid:
        raise GuardFailed(f"{path}: expected group gid {gid}, got {info.st_gid}")
    if mode is not None and stat.S_IMODE(info.st_mode) != mode:
        raise GuardFailed(
            f"{path}: expected mode {mode:o}, got {stat.S_IMODE(info.st_mode):o}"
        )
    return info


def validate_owned_tree(path: Path, root: Path) -> Path:
    path = canonical_existing(path)
    root = canonical_existing(root, kind="dir")
    if path != root and not path.is_relative_to(root):
        raise GuardFailed(f"{path} is outside the owned tree {root}")
    return path


def validate_tree_has_no_links(root: Path) -> None:
    root = canonical_existing(root, kind="dir")
    for current, dirs, files in os.walk(root, followlinks=False):
        current_path = Path(current)
        for name in dirs + files:
            entry = current_path / name
            info = entry.lstat()
            if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
                raise GuardFailed(f"candidate tree contains a redirected entry: {entry}")
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
                raise GuardFailed(f"candidate tree contains an unsupported file type: {entry}")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_trusted_pins(path: Path) -> dict:
    """Load the tracked, reviewed pin list.  No PR head is trusted directly."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardFailed(f"cannot read trusted pin list: {exc}") from exc
    if not isinstance(document, dict) or document.get("schema") != 1:
        raise GuardFailed("trusted pin list has an unsupported schema")
    if document.get("repository") != CANDIDATE_REPOSITORY:
        raise GuardFailed("trusted pin list is for another repository")
    if document.get("candidate_ref") != CANDIDATE_REF:
        raise GuardFailed("trusted pin list is for another candidate ref")
    pins = document.get("pins")
    if not isinstance(pins, dict) or not pins:
        raise GuardFailed("trusted pin list has no pins")
    for sha, entry in pins.items():
        if not isinstance(sha, str) or not PINNED_CANDIDATE_PATTERN.fullmatch(sha):
            raise GuardFailed("trusted pin list contains a non-full SHA")
        if not isinstance(entry, dict) or entry.get("approved") is not True:
            raise GuardFailed("trusted pin list contains an unapproved pin")
        preserves = entry.get("preserves")
        if preserves is not None and (
            not isinstance(preserves, str)
            or not PINNED_CANDIDATE_PATTERN.fullmatch(preserves)
            or preserves not in pins
        ):
            raise GuardFailed("trusted pin list has an invalid preserved pin")
    if REVIEWED_BASE_SHA not in pins or CURRENT_APPROVED_SHA not in pins:
        raise GuardFailed("trusted pin list is missing the reviewed or current pin")
    if pins[CURRENT_APPROVED_SHA].get("preserves") != REVIEWED_BASE_SHA:
        raise GuardFailed("current approved pin does not preserve the reviewed base")
    return document


def select_trusted_pin(pins: dict, candidate_sha: str) -> dict:
    entry = pins.get("pins", {}).get(candidate_sha)
    if not isinstance(entry, dict) or entry.get("approved") is not True:
        raise GuardFailed("candidate SHA is not an independently approved tracked pin")
    return entry


def validate_provenance(
    document: dict,
    *,
    candidate_sha: str,
    workflow_sha: str,
    pins: dict,
    pin_list_sha256: str,
) -> dict:
    required = {
        "repository",
        "event",
        "workflow_ref",
        "workflow_sha",
        "candidate_ref",
        "candidate_sha",
        "origin_url",
        "pin_list_sha256",
        "base_sha",
        "base_is_ancestor",
    }
    missing = required.difference(document)
    if missing:
        raise GuardFailed(f"provenance is missing: {sorted(missing)}")
    if document["repository"] != CANDIDATE_REPOSITORY:
        raise GuardFailed("provenance repository is not the reviewed same repository")
    if document["origin_url"] not in CANDIDATE_ORIGINS:
        raise GuardFailed("provenance origin is not the reviewed repository")
    if document["event"] != "workflow_dispatch":
        raise GuardFailed("candidate runs only from an explicit workflow_dispatch")
    if document["workflow_ref"] != "refs/heads/main":
        raise GuardFailed("candidate runs only from main")
    if document["candidate_ref"] != CANDIDATE_REF:
        raise GuardFailed("candidate provenance does not name #17")
    if not PINNED_CANDIDATE_PATTERN.fullmatch(workflow_sha):
        raise GuardFailed("workflow SHA is not a full commit SHA")
    if document["workflow_sha"] != workflow_sha:
        raise GuardFailed("provenance workflow SHA does not match the dispatch")
    if document["pin_list_sha256"] != pin_list_sha256:
        raise GuardFailed("provenance pin-list hash does not match the tracked file")
    if document["candidate_sha"] != candidate_sha:
        raise GuardFailed("provenance candidate SHA does not match the requested SHA")
    entry = select_trusted_pin(pins, candidate_sha)
    base_sha = entry.get("preserves") or ""
    if document["base_sha"] != base_sha:
        raise GuardFailed("provenance base SHA does not match the tracked pin entry")
    if base_sha:
        select_trusted_pin(pins, base_sha)
        if document["base_is_ancestor"] is not True:
            raise GuardFailed("the tracked base is not proved to be an ancestor")
    elif document["base_is_ancestor"] is not False:
        raise GuardFailed("a base-less pin must report base_is_ancestor false")
    return document


def parse_compiler_artifacts(stdout: str) -> list[dict]:
    artifacts: list[dict] = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise GuardFailed(f"cargo emitted malformed JSON: {exc}") from exc
        if isinstance(row, dict) and row.get("reason") == "compiler-artifact":
            artifacts.append(row)
    return artifacts


def lexical_under(value: str, root: Path) -> Path:
    path = Path(value)
    if (
        not path.is_absolute()
        or ".." in path.parts
        or any(ord(char) < 32 for char in value)
    ):
        raise GuardFailed(f"artifact path is ambiguous: {value!r}")
    normalized = Path(os.path.normpath(str(path)))
    root = Path(os.path.normpath(str(root)))
    if not normalized.is_relative_to(root):
        raise GuardFailed(f"artifact path escapes its owned tree: {value!r}")
    return normalized


def select_test_artifact(
    stdout: str,
    *,
    source_dir: Path,
    target_dir: Path,
) -> TestArtifact:
    """Select from sealed Cargo JSON, binding package and reviewed source.

    This function never opens or stats the candidate-controlled artifact path.
    The confined build identity validates and streams the exact bytes later.
    """
    expected_manifest = source_dir / "crates/alloto-core/Cargo.toml"
    expected_source = source_dir / "crates/alloto-core/src/lib.rs"
    matches: list[TestArtifact] = []
    for row in parse_compiler_artifacts(stdout):
        target = row.get("target")
        profile = row.get("profile")
        if not isinstance(target, dict) or not isinstance(profile, dict):
            continue
        if target.get("name") not in {"alloto-core", "alloto_core"}:
            continue
        kinds = target.get("kind")
        if not isinstance(kinds, list) or "lib" not in kinds:
            continue
        if profile.get("test") is not True:
            continue
        package_id = row.get("package_id")
        executable = row.get("executable")
        manifest = row.get("manifest_path")
        src_path = target.get("src_path")
        if not all(isinstance(value, str) and value for value in (
            package_id, executable, manifest, src_path
        )):
            raise GuardFailed(
                "the matching compiler artifact is missing package/source identity"
            )
        manifest_path = lexical_under(manifest, source_dir)
        source_path = lexical_under(src_path, source_dir)
        executable_path = lexical_under(executable, target_dir)
        if "#" not in package_id or not (
            "alloto-core" in package_id or "alloto_core" in package_id
        ):
            raise GuardFailed("the compiler artifact is not the alloto-core package")
        if manifest_path != expected_manifest:
            raise GuardFailed("the compiler artifact manifest is not the alloto-core crate")
        if source_path != expected_source:
            raise GuardFailed("the compiler artifact source is not alloto-core's lib.rs")
        matches.append(
            TestArtifact(
                executable=executable_path,
                package_id=package_id,
                manifest_path=manifest_path,
                src_path=source_path,
            )
        )
    if len(matches) != 1:
        raise GuardFailed(
            "expected exactly one alloto-core profile.test compiler artifact, "
            f"got {len(matches)}"
        )
    return matches[0]


def parse_test_list(stdout: str) -> list[str]:
    names: list[str] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if not LIST_LINE_PATTERN.fullmatch(line):
            raise GuardFailed(f"unexpected --list row: {line!r}")
        name = line[: -len(": test")]
        if not TEST_NAME_PATTERN.fullmatch(name):
            raise GuardFailed(f"unexpected test name: {name!r}")
        if name in names:
            raise GuardFailed(f"duplicate test name: {name}")
        names.append(name)
    return names


def verify_test_manifest(names: list[str]) -> dict[str, int]:
    unique = set(names)
    if len(unique) != len(names):
        raise GuardFailed("the test manifest contains duplicates")
    if unique != set(EXPECTED_TESTS):
        missing = sorted(set(EXPECTED_TESTS).difference(unique))
        extra = sorted(unique.difference(EXPECTED_TESTS))
        raise GuardFailed(
            f"test manifest differs from the 21-test baseline: missing={missing} extra={extra}"
        )
    counts = {module: 0 for module in EXPECTED_COUNTS}
    for name in names:
        module = name.split("::", 2)[1]
        counts[module] += 1
    if counts != EXPECTED_COUNTS:
        raise GuardFailed(
            f"module counts differ from the unique baseline: {counts} != {EXPECTED_COUNTS}"
        )
    if len(names) != EXPECTED_MACOS_BASELINE:
        raise GuardFailed(
            f"expected {EXPECTED_MACOS_BASELINE} tests, got {len(names)}"
        )
    return counts


def parse_libtest_results(
    stdout: str,
    *,
    allow_terse: bool = False,
    listed_names: list[str] | None = None,
) -> dict:
    results: dict[str, str] = {}
    summary: tuple[int, int, int, int] | None = None
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        match = RESULT_LINE_PATTERN.fullmatch(line)
        if match:
            name, result = match.groups()
            if name in results:
                raise GuardFailed(f"duplicate test result row: {name}")
            results[name] = result
            continue
        summary_match = RESULT_SUMMARY_PATTERN.fullmatch(line)
        if summary_match:
            summary = tuple(
                int(summary_match.group(index)) for index in (2, 3, 4, 6)
            )
    if summary is None:
        raise GuardFailed("the test suite did not emit a parseable result summary")
    passed, failed, ignored, filtered = summary
    # `filtered out` counts the rest of the lib test binary, so it is reported
    # but never added to the 21-test setup baseline.
    if results:
        if len(results) != EXPECTED_MACOS_BASELINE:
            raise GuardFailed(
                f"expected {EXPECTED_MACOS_BASELINE} per-test result rows, got {len(results)}"
            )
        if set(results) != set(EXPECTED_TESTS):
            raise GuardFailed("the executed tests differ from the listed baseline")
        if listed_names is not None and set(listed_names) != set(EXPECTED_TESTS):
            raise GuardFailed("the run names disagree with the listed baseline")
        actual_passed = sum(result == "ok" for result in results.values())
        actual_failed = sum(result == "FAILED" for result in results.values())
        actual_ignored = sum(result == "ignored" for result in results.values())
        if (actual_passed, actual_failed, actual_ignored) != (passed, failed, ignored):
            raise GuardFailed("the per-test rows disagree with the suite summary")
        failures = sorted(name for name, result in results.items() if result != "ok")
    else:
        # Actual libtest can be forced to terse output, which has only the
        # independent footer.  The exact list was already proved separately, so
        # the footer must account for all 21 matching tests.
        if not allow_terse:
            raise GuardFailed("terse libtest output is accepted only from the terse lane")
        if listed_names is None or set(listed_names) != set(EXPECTED_TESTS):
            raise GuardFailed("terse output has no independent 21-test list")
        if passed + failed + ignored != EXPECTED_MACOS_BASELINE:
            raise GuardFailed(
                "terse footer does not account for exactly the 21 listed tests"
            )
        failures = []
    return {
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "filtered": filtered,
        "failures": failures,
        "results": results,
        "terse": not results,
    }


def isolated_environment(
    scratch: Path, *, opt_in: bool = False, user: str | None = None
) -> dict[str, str]:
    env = {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "RUST_BACKTRACE": "0",
    }
    for key in ISOLATED_KEYS:
        env[key] = str(scratch / SANDBOX_SUBDIRS[key])
    if user is not None:
        env["USER"] = user
        env["LOGNAME"] = user
    if opt_in:
        env["ALLOTO_ISOLATED_MUTATION_TESTS"] = "1"
    return env


def build_environment(
    *,
    build: Identity,
    toolchain_bin: Path,
    rustup_home: Path,
    target_dir: Path,
    channel: str,
) -> dict[str, str]:
    env = isolated_environment(build.work_home, user=build.name)
    env.update(
        {
            "PATH": f"{toolchain_bin}:/usr/bin:/bin:/usr/sbin:/sbin",
            "CARGO_HOME": str(build.cargo_home),
            "RUSTUP_HOME": str(rustup_home),
            "RUSTUP_TOOLCHAIN": channel,
            "CARGO_TARGET_DIR": str(target_dir),
            "CARGO_TERM_COLOR": "never",
            "CARGO_NET_RETRY": "2",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    return env


def assert_clean_environment(env: dict[str, str]) -> None:
    forbidden_prefixes = ("GITHUB_", "SUDO_", "SSH_", "ACTIONS_")
    forbidden_exact = {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "CARGO_REGISTRIES_CRATES_IO_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
    }
    for key in env:
        if key in forbidden_exact or key.startswith(forbidden_prefixes):
            raise GuardFailed(f"inherited sensitive environment variable: {key}")


def sandbox_profile(*, deny_network: bool, denied_roots: list[Path]) -> str:
    def quote(path: Path) -> str:
        return str(path).replace("\\", "\\\\").replace('"', '\\"')

    lines = ["(version 1)", "(allow default)"]
    if deny_network:
        lines.append("(deny network*)")
    unique = []
    for root in denied_roots:
        root = canonical_existing(root)
        if root != Path("/") and root not in unique:
            unique.append(root)
    if unique:
        lines.append("(deny file-read* file-write*")
        lines.extend(f'  (subpath "{quote(root)}")' for root in unique)
        lines.append(")")
    return "\n".join(lines) + "\n"


def validate_runner_namespace(
    *,
    runner_home: str,
    runner_uid: int,
    base: Path,
) -> Path:
    if runner_uid <= 0:
        raise IsolationUnavailable("runner uid is not a real non-root account")
    home = canonical_existing(runner_home, kind="dir")
    info = home.lstat()
    if info.st_uid != runner_uid:
        raise GuardFailed("runner home is not owned by the invoking runner account")
    if info.st_mode & 0o022:
        raise GuardFailed("runner home is group- or world-writable")
    if home == Path("/"):
        raise GuardFailed("runner home is the filesystem root")
    if base == home or base.is_relative_to(home) or home.is_relative_to(base):
        raise GuardFailed("the synthetic tree overlaps the real runner home")
    return home


def snapshot(paths: list[Path]) -> list[tuple]:
    entries: set[tuple] = set()

    def record(item: Path) -> None:
        info = item.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_reparse_tag", 0):
            raise GuardFailed(f"redirected synthetic entry: {item}")
        digest = ""
        if stat.S_ISREG(info.st_mode):
            digest = hashlib.sha256(item.read_bytes()).hexdigest()
        elif not stat.S_ISDIR(info.st_mode):
            raise GuardFailed(f"unsupported synthetic entry: {item}")
        entries.add(
            (
                str(item),
                "dir" if stat.S_ISDIR(info.st_mode) else "file",
                info.st_dev,
                info.st_ino,
                info.st_uid,
                info.st_gid,
                info.st_mode,
                info.st_size,
                info.st_mtime_ns,
                info.st_ctime_ns,
                digest,
            )
        )

    for path in paths:
        canonical_existing(path)
        record(path)
        if not path.is_dir():
            continue
        for current, dirs, files in os.walk(path, followlinks=False):
            current_path = Path(current)
            record(current_path)
            for name in dirs + files:
                record(current_path / name)
    return sorted(entries)


def verify_snapshot(before: list[tuple], after: list[tuple]) -> list[str]:
    if before == after:
        return []
    return sorted(
        {repr(entry) for entry in before}.symmetric_difference(
            {repr(entry) for entry in after}
        )
    )[:10]


def probe_main(spec_json: str) -> int:
    """Run as the test identity; report real OS outcomes without leaking data."""
    try:
        spec = json.loads(spec_json)
    except ValueError:
        return 2
    results: dict[str, str] = {}

    def classify(name: str, operation) -> None:
        try:
            operation()
        except PermissionError:
            results[name] = "denied"
        except FileNotFoundError:
            results[name] = "missing"
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                results[name] = "denied"
            else:
                results[name] = f"error:{exc.errno}"
        except Exception as exc:  # pragma: no cover - defensive
            results[name] = f"exception:{type(exc).__name__}"
        else:
            results[name] = "allowed"

    def scratch_write() -> None:
        with open(spec["scratch"], "wb") as handle:
            handle.write(b"alloto-synthetic")
        with open(spec["scratch"], "rb") as handle:
            if handle.read() != b"alloto-synthetic":
                raise OSError(errno.EIO, "scratch readback mismatch")

    def scratch_fresh() -> None:
        fresh = spec["scratch_fresh"]
        fd = os.open(fresh, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            os.write(fd, b"fresh")
        finally:
            os.close(fd)
        os.unlink(fresh)

    def open_read(path: str) -> None:
        fd = os.open(path, os.O_RDONLY)
        os.close(fd)

    def open_write(path: str) -> None:
        fd = os.open(path, os.O_WRONLY)
        os.close(fd)

    def fresh_create(path: str) -> None:
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        os.close(fd)
        os.unlink(path)

    def network_connect() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(1)
            sock.connect(("127.0.0.1", 9))
        finally:
            sock.close()

    classify("scratch_write", scratch_write)
    classify("scratch_fresh", scratch_fresh)
    classify("protected_read", lambda: open_read(spec["protected_file"]))
    classify("protected_write", lambda: open_write(spec["protected_file"]))
    classify("protected_fresh", lambda: fresh_create(spec["protected_fresh"]))
    classify("network_connect", network_connect)
    print(json.dumps(results, sort_keys=True))
    return 0


def stream_artifact_main(spec_json: str) -> int:
    """Confined build identity: validate one owned artifact path and stream it."""
    try:
        spec = json.loads(spec_json)
        path = Path(spec["path"])
        target_dir = Path(os.path.realpath(spec["target_dir"]))
        max_bytes = int(spec["max_bytes"])
    except (KeyError, TypeError, ValueError):
        return 2
    try:
        real_path = Path(os.path.realpath(path))
        if not real_path.is_relative_to(target_dir):
            return 2
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        descriptor = os.open(path, flags)
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
                return 2
            while True:
                chunk = os.read(descriptor, 64 * 1024)
                if not chunk:
                    break
                write_all(1, chunk)
        finally:
            os.close(descriptor)
    except OSError:
        return 2
    return 0


def verify_probe(observed: dict, expected: dict) -> None:
    if observed != expected:
        raise GuardFailed(
            f"boundary probe mismatch: expected {expected}, observed {observed}"
        )


def open_fresh_root(path: Path, *, mode: int = 0o600) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, mode)


def write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError(errno.EIO, "short write")
        view = view[written:]


def run_bounded(
    identity: Identity,
    argv: list[str | Path],
    *,
    env: dict[str, str],
    cwd: Path,
    profile: Path,
    destination: Path,
    max_bytes: int,
    timeout: int = SUBPROCESS_TIMEOUT_SECONDS,
) -> tuple[int, Path, int]:
    """Stream one confined child output into a fresh root-owned file, bounded."""
    assert_clean_environment(env)
    command = [
        "/usr/bin/sudo",
        "-u",
        identity.name,
        "-H",
        "/usr/bin/env",
        "-i",
        *[f"{key}={value}" for key, value in sorted(env.items())],
        str(SANDBOX_EXEC),
        "-f",
        str(profile),
        *[str(argument) for argument in argv],
    ]
    descriptor = open_fresh_root(destination)
    total = 0
    process: subprocess.Popen[bytes] | None = None
    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        assert process.stdout is not None
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise GuardFailed(f"confined command timed out: {destination.name}")
            ready, _, _ = select.select([process.stdout], [], [], min(remaining, 1.0))
            if not ready:
                if process.poll() is None:
                    continue
                # The child exited.  Drain any final bytes before breaking.
            chunk = os.read(process.stdout.fileno(), 64 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise GuardFailed(
                    f"confined output exceeded {max_bytes} bytes: {destination.name}"
                )
            write_all(descriptor, chunk)
        remaining = max(1.0, deadline - time.monotonic())
        try:
            return_code = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise GuardFailed(
                f"confined command timed out: {destination.name}"
            ) from exc
        return return_code, destination, total
    finally:
        os.close(descriptor)
        if process is not None:
            if process.stdout is not None:
                process.stdout.close()
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=5)
                except subprocess.SubprocessError:
                    pass


def read_bounded_text(path: Path, *, max_bytes: int) -> str:
    data = path.read_bytes()
    if len(data) > max_bytes:
        raise GuardFailed(f"bounded output file grew unexpectedly: {path.name}")
    return data.decode("utf-8", "replace")


def write_private_text(path: Path, text: str, *, mode: int = 0o444) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)


def copy_tree(source: Path, destination: Path) -> None:
    source = canonical_existing(source, kind="dir")
    if destination.exists():
        raise GuardFailed(f"toolchain destination already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    # APFS clone where possible; fall back to a normal copy.
    result = subprocess.run(
        ["/bin/cp", "-cR", str(source), str(destination)],
        capture_output=True,
        text=True,
        check=False,
        timeout=1800,
    )
    if result.returncode != 0:
        shutil.rmtree(destination, ignore_errors=True)
        shutil.copytree(source, destination, symlinks=True)


def make_readable_tree(root: Path) -> None:
    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        os.chmod(current_path, 0o555)
        for name in files:
            file_path = current_path / name
            if file_path.is_symlink():
                continue
            mode = stat.S_IMODE(file_path.lstat().st_mode)
            os.chmod(file_path, 0o555 if mode & 0o111 else 0o444)


def make_owned_tree(
    root: Path,
    *,
    uid: int,
    gid: int,
    dir_mode: int = 0o700,
    file_mode: int = 0o600,
) -> None:
    for current, dirs, files in os.walk(root):
        current_path = Path(current)
        os.chown(current_path, uid, gid)
        os.chmod(current_path, dir_mode)
        for name in files:
            file_path = current_path / name
            if file_path.is_symlink():
                continue
            os.chown(file_path, uid, gid)
            os.chmod(file_path, file_mode)


def _run_checked(
    argv: list[str], *, sensitive: bool = False
) -> subprocess.CompletedProcess:
    result = subprocess.run(
        argv, capture_output=True, text=True, check=False, timeout=120
    )
    if result.returncode != 0:
        detail = "" if sensitive else f": {result.stderr.strip()}"
        raise IsolationUnavailable(f"provisioning command failed ({argv[0]}){detail}")
    return result


def create_identity(
    *,
    label: str,
    uid: int,
    account_home: Path,
    work_home: Path,
    tmp: Path,
    cargo_home: Path | None,
    journal: CleanupJournal,
) -> Identity:
    suffix = secrets.token_hex(4)
    name = f"alloto_d1_{label}_{suffix}"[:31]
    import pwd

    try:
        pwd.getpwnam(name)
    except KeyError:
        pass
    else:
        raise IsolationUnavailable("generated synthetic account name already exists")
    # Record before creation so a partially created account is still removed.
    journal.add_user(name)
    password = secrets.token_hex(SYNTHETIC_PASSWORD_BYTES)
    try:
        _run_checked(
            [
                "/usr/sbin/sysadminctl",
                "-addUser",
                name,
                "-fullName",
                f"Alloto D1 {label}",
                "-UID",
                str(uid),
                "-GID",
                "20",
                "-shell",
                "/bin/zsh",
                "-home",
                str(account_home),
                "-password",
                password,
            ],
            sensitive=True,
        )
    finally:
        del password

    entry = pwd.getpwnam(name)
    if entry.pw_uid != uid or entry.pw_gid != 20:
        raise IsolationUnavailable("created identity does not have the requested ids")
    groups = _run_checked(["/usr/bin/id", "-Gn", name]).stdout.split()
    if "admin" in groups:
        raise IsolationUnavailable("created identity unexpectedly belongs to admin")
    for path in (work_home, tmp):
        path.mkdir(parents=True, exist_ok=True)
    if cargo_home is not None:
        cargo_home.mkdir(parents=True, exist_ok=True)
    return Identity(
        name=name,
        uid=uid,
        gid=20,
        account_home=account_home,
        work_home=work_home,
        tmp=tmp,
        cargo_home=cargo_home,
    )


def prepare_identities(
    base: Path, journal: CleanupJournal
) -> tuple[Identity, Identity]:
    import pwd

    used = {entry.pw_uid for entry in pwd.getpwall()}
    free = [uid for uid in range(4500, 4700) if uid not in used]
    if len(free) < 2:
        raise IsolationUnavailable("no free synthetic uid range on this host")
    build_uid, test_uid = free[0], free[1]
    accounts = base / "accounts"
    accounts.mkdir(mode=0o711)
    build_home = accounts / "build-home"
    test_home = accounts / "test-home"
    for home in (build_home, test_home):
        home.mkdir(mode=0o700)
        os.chmod(home, 0o700)
    build_work = base / "build" / "home"
    build_tmp = build_work / "tmp"
    build_cargo = base / "build" / "cargo"
    for path in (build_work.parent, build_work, build_tmp, build_cargo):
        path.mkdir(parents=True, exist_ok=True)
    build = create_identity(
        label="build",
        uid=build_uid,
        account_home=build_home,
        work_home=build_work,
        tmp=build_tmp,
        cargo_home=build_cargo,
        journal=journal,
    )
    for path in (build_work, build_tmp, build_cargo):
        make_owned_tree(path, uid=build.uid, gid=build.gid)
    test_scratch = base / "scratch"
    test_scratch.mkdir(mode=0o700)
    test = create_identity(
        label="test",
        uid=test_uid,
        account_home=test_home,
        work_home=test_scratch,
        tmp=test_scratch / "tmp",
        cargo_home=None,
        journal=journal,
    )
    for home in (build_home, test_home):
        os.chown(home, 0, 0)
        os.chmod(home, 0o700)
    return build, test


def prepare_protected_tree(base: Path) -> tuple[list[Path], Path, Path]:
    protected = base / "protected"
    protected.mkdir(mode=0o755)
    config = protected / "client-config"
    config.mkdir(mode=0o755)
    protected_file = config / ".claude" / "settings.json"
    protected_fresh_dir = config / ".codex"
    for directory in (config / ".claude", protected_fresh_dir, config / ".config"):
        directory.mkdir(mode=0o755)
    protected_file.parent.mkdir(parents=True, exist_ok=True)
    protected_file.write_bytes(PROTECTED_CANARY)
    (protected_fresh_dir / "config.toml").write_bytes(b"model = 'synthetic'\n")
    (config / ".config" / "synthetic.json").write_bytes(b"{}\n")
    for root, dirs, files in os.walk(protected):
        for name in dirs:
            path = Path(root) / name
            os.chmod(path, 0o755)
            os.chown(path, 0, 0)
        for name in files:
            path = Path(root) / name
            os.chmod(path, 0o600)
            os.chown(path, 0, 0)
    os.chmod(protected, 0o755)
    os.chown(protected, 0, 0)
    return [protected, config], protected_file, protected_fresh_dir


def prepare_scratch(identity: Identity) -> Path:
    scratch = identity.work_home
    for relative in set(SANDBOX_SUBDIRS.values()):
        (scratch / relative).mkdir(parents=True, exist_ok=True)
    make_owned_tree(scratch, uid=identity.uid, gid=identity.gid)
    (scratch / "existing.bin").write_bytes(b"start")
    (scratch / "existing.bin").chmod(0o600)
    (scratch / "existing.bin").chown(identity.uid, identity.gid)
    return scratch


def write_probe_script(base: Path) -> Path:
    # The reviewed harness is the probe too: no separate candidate-owned code.
    destination = base / "harness.py"
    shutil.copy2(Path(__file__).resolve(), destination)
    os.chmod(destination, 0o444)
    os.chown(destination, 0, 0)
    return destination


def run_boundary_proof(
    *,
    test: Identity,
    scratch: Path,
    protected_file: Path,
    protected_fresh_dir: Path,
    profile: Path,
    probe_script: Path,
    output: Path,
) -> dict:
    scratch_file = scratch / "existing.bin"
    scratch_fresh = scratch / "fresh-create.bin"
    spec = {
        "scratch": str(scratch_file),
        "scratch_fresh": str(scratch_fresh),
        "protected_file": str(protected_file),
        "protected_fresh": str(protected_fresh_dir / "alloto-should-not-exist"),
    }
    env = isolated_environment(scratch, user=test.name)
    assert_clean_environment(env)
    command = [
        "/usr/bin/python3",
        "-I",
        "-B",
        "-S",
        str(probe_script),
        "--_probe",
        json.dumps(spec),
    ]
    return_code, output_path, _ = run_bounded(
        test,
        command,
        env=env,
        cwd=scratch,
        profile=profile,
        destination=output,
        max_bytes=MAX_HELPER_OUTPUT_BYTES,
    )
    text = read_bounded_text(output_path, max_bytes=MAX_HELPER_OUTPUT_BYTES)
    if return_code != 0 or not text.strip():
        raise GuardFailed("boundary probe did not run")
    try:
        observed = json.loads(text)
    except ValueError as exc:
        raise GuardFailed(f"boundary probe emitted malformed JSON: {exc}") from exc
    expected = {
        "scratch_write": "allowed",
        "scratch_fresh": "allowed",
        "protected_read": "denied",
        "protected_write": "denied",
        "protected_fresh": "denied",
        "network_connect": "denied",
    }
    if not isinstance(observed, dict):
        raise GuardFailed("boundary probe emitted a non-object result")
    verify_probe(observed, expected)
    return observed


def source_environment(build: Identity) -> dict[str, str]:
    return isolated_environment(build.work_home, user=build.name)


def import_candidate_source(
    *,
    build: Identity,
    archive: Path,
    source_dir: Path,
    base: Path,
    profile: Path,
) -> None:
    source_dir.mkdir(mode=0o700, exist_ok=True)
    os.chown(source_dir, build.uid, build.gid)
    os.chmod(source_dir, 0o700)
    env = source_environment(build)
    return_code, output, _ = run_bounded(
        build,
        ["/usr/bin/tar", "-xf", str(archive), "-C", str(source_dir)],
        env=env,
        cwd=base,
        profile=profile,
        destination=base / "build" / "source-extract.log",
        max_bytes=MAX_HELPER_OUTPUT_BYTES,
    )
    if return_code != 0:
        raise GuardFailed("candidate archive extraction failed")
    if read_bounded_text(output, max_bytes=MAX_HELPER_OUTPUT_BYTES).strip():
        raise GuardFailed("candidate archive extraction produced unexpected output")
    checks = (
        ("-type", "l"),
        ("!", "-type", "f", "!", "-type", "d"),
    )
    for index, expression in enumerate(checks):
        return_code, output, _ = run_bounded(
            build,
            [
                "/usr/bin/find",
                str(source_dir),
                *expression,
                "-print",
                "-quit",
            ],
            env=env,
            cwd=base,
            profile=profile,
            destination=base / "build" / f"source-check-{index}.txt",
            max_bytes=MAX_HELPER_OUTPUT_BYTES,
        )
        text = read_bounded_text(output, max_bytes=MAX_HELPER_OUTPUT_BYTES)
        if return_code != 0 or text.strip():
            raise GuardFailed("candidate source contains a redirected or special entry")
    return_code, _, _ = run_bounded(
        build,
        ["/bin/chmod", "-R", "a+rX", str(source_dir)],
        env=env,
        cwd=base,
        profile=profile,
        destination=base / "build" / "source-chmod.log",
        max_bytes=MAX_HELPER_OUTPUT_BYTES,
    )
    if return_code != 0:
        raise GuardFailed("could not make the imported source readable")


def fetch_dependencies(
    *,
    build: Identity,
    source_dir: Path,
    base: Path,
    toolchain_bin: Path,
    rustup_home: Path,
    target_dir: Path,
    channel: str,
    fetch_profile: Path,
) -> None:
    cargo = toolchain_bin / "cargo"
    if not cargo.is_file():
        raise IsolationUnavailable("the pinned cargo shim is missing")
    env = build_environment(
        build=build,
        toolchain_bin=toolchain_bin,
        rustup_home=rustup_home,
        target_dir=target_dir,
        channel=channel,
    )
    return_code, _, _ = run_bounded(
        build,
        [cargo, "fetch", "--locked"],
        env=env,
        cwd=source_dir,
        profile=fetch_profile,
        destination=base / "build" / "fetch.log",
        max_bytes=MAX_FETCH_OUTPUT_BYTES,
    )
    if return_code != 0:
        raise GuardFailed("locked dependency fetch failed")


def build_candidate(
    *,
    build: Identity,
    source_dir: Path,
    base: Path,
    toolchain_bin: Path,
    rustup_home: Path,
    target_dir: Path,
    channel: str,
    build_profile: Path,
    helper_script: Path,
) -> tuple[Path, str, int, int]:
    cargo = toolchain_bin / "cargo"
    if not cargo.is_file():
        raise IsolationUnavailable("the pinned cargo shim is missing")
    env = build_environment(
        build=build,
        toolchain_bin=toolchain_bin,
        rustup_home=rustup_home,
        target_dir=target_dir,
        channel=channel,
    )
    env["CARGO_NET_OFFLINE"] = "true"
    return_code, output, output_size = run_bounded(
        build,
        [
            cargo,
            "test",
            "--locked",
            "--offline",
            "-p",
            "alloto-core",
            "--lib",
            "--no-run",
            "--message-format=json",
        ],
        env=env,
        cwd=source_dir,
        profile=build_profile,
        destination=base / "build" / "cargo-output.jsonl",
        max_bytes=MAX_BUILD_OUTPUT_BYTES,
    )
    text = read_bounded_text(output, max_bytes=MAX_BUILD_OUTPUT_BYTES)
    if return_code != 0:
        detail = text.strip().splitlines()[-8:]
        raise GuardFailed("candidate build failed: " + " | ".join(detail))
    artifact = select_test_artifact(text, source_dir=source_dir, target_dir=target_dir)

    staged_dir = base / "staged"
    staged_dir.mkdir(mode=0o711, exist_ok=True)
    staged = staged_dir / "alloto-core-setup-tests"
    helper_env = source_environment(build)
    spec = {
        "path": str(artifact.executable),
        "target_dir": str(target_dir),
        "max_bytes": MAX_ARTIFACT_BYTES,
    }
    command = [
        "/usr/bin/python3",
        "-I",
        "-B",
        "-S",
        str(helper_script),
        "--_stream-artifact",
        json.dumps(spec),
    ]
    stream_rc, _, artifact_bytes = run_bounded(
        build,
        command,
        env=helper_env,
        cwd=base,
        profile=build_profile,
        destination=staged,
        max_bytes=MAX_ARTIFACT_BYTES,
    )
    if stream_rc != 0:
        raise GuardFailed("confined artifact stream failed")
    os.chown(staged, 0, 0)
    os.chmod(staged, 0o555)
    staged_digest = sha256_file(staged)
    return staged, staged_digest, output_size, artifact_bytes


def list_and_run(
    *,
    test: Identity,
    staged: Path,
    scratch: Path,
    work: Path,
    profile: Path,
    outputs: Path,
    report: Report,
) -> None:
    outputs.mkdir(mode=0o700, exist_ok=True)
    list_env = isolated_environment(scratch, user=test.name)
    return_code, list_path, _ = run_bounded(
        test,
        [staged, "--ignored", "--list", "setup::"],
        env=list_env,
        cwd=work,
        profile=profile,
        destination=outputs / "list.txt",
        max_bytes=MAX_TEST_OUTPUT_BYTES,
    )
    list_text = read_bounded_text(list_path, max_bytes=MAX_TEST_OUTPUT_BYTES)
    if return_code != 0:
        raise GuardFailed("test listing failed")
    names = parse_test_list(list_text)
    report.listed = len(names)
    report.test_names = names
    report.by_module = verify_test_manifest(names)

    run_env = isolated_environment(scratch, opt_in=True, user=test.name)
    return_code, run_path, _ = run_bounded(
        test,
        [
            staged,
            "--ignored",
            "setup::",
            "--test-threads=1",
            "--format",
            "pretty",
        ],
        env=run_env,
        cwd=work,
        profile=profile,
        destination=outputs / "run.txt",
        max_bytes=MAX_TEST_OUTPUT_BYTES,
    )
    run_text = read_bounded_text(run_path, max_bytes=MAX_TEST_OUTPUT_BYTES)
    if not run_text:
        raise GuardFailed("the suite produced no result output")
    summary = parse_libtest_results(
        run_text, allow_terse=True, listed_names=names
    )
    report.passed = summary["passed"]
    report.failed = summary["failed"]
    report.ignored = summary["ignored"]
    report.failures = summary["failures"]
    if return_code != 0 or summary["failed"] or summary["ignored"]:
        raise GuardFailed(
            f"suite did not pass: exit={return_code} "
            f"passed={summary['passed']} failed={summary['failed']} "
            f"ignored={summary['ignored']}"
        )
    if summary["passed"] != EXPECTED_MACOS_BASELINE:
        raise GuardFailed(
            f"expected exactly {EXPECTED_MACOS_BASELINE} passes, got {summary['passed']}"
        )


def write_report(path: Path | None, report: Report) -> None:
    document = report.to_json()
    print(json.dumps(document, indent=2, sort_keys=True))
    if path is None:
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(path, 0o644)


def cleanup_identity_name(name: str) -> None:
    result = subprocess.run(
        ["/usr/sbin/sysadminctl", "-deleteUser", name],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if result.returncode != 0:
        raise IsolationUnavailable(f"could not delete synthetic identity {name}")


def main(
    argv: list[str] | None = None,
    *,
    platform: str | None = None,
    euid: int | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Prove the independent hosted D1 isolation boundary and run the ignored setup suite."
    )
    parser.add_argument("--candidate-archive", type=Path, required=False)
    parser.add_argument("--pins", type=Path, required=False)
    parser.add_argument("--approved-hosted-launch", required=False)
    parser.add_argument("--hosted-runner-environment", required=False)
    parser.add_argument("--hosted-runner-os", required=False)
    parser.add_argument("--hosted-github-actions", required=False)
    parser.add_argument("--hosted-repository", required=False)
    parser.add_argument("--candidate-sha", required=False)
    parser.add_argument("--workflow-sha", required=False)
    parser.add_argument("--provenance", type=Path, required=False)
    parser.add_argument("--runner-home", required=False)
    parser.add_argument("--runner-uid", type=int, required=False)
    parser.add_argument("--runner-rustup-home", type=Path, required=False)
    parser.add_argument("--runner-cargo-bin", type=Path, required=False)
    parser.add_argument("--toolchain-channel", default="1.100.1")
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--_probe", help=argparse.SUPPRESS)
    parser.add_argument("--_stream-artifact", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args._stream_artifact is not None:
        return stream_artifact_main(args._stream_artifact)
    if args._probe is not None:
        return probe_main(args._probe)

    platform = platform or sys.platform
    if euid is None:
        euid = os.geteuid() if hasattr(os, "geteuid") else -1
    report = Report(started_at=current_timestamp())
    report_path = args.report

    if platform != "darwin":
        report.status = "refused"
        report.stage = "platform"
        report.reason = (
            f"{platform}: the hosted boundary is implemented only for macOS; "
            "Windows and Linux fail closed."
        )
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE
    if euid != 0:
        report.status = "refused"
        report.stage = "provisioner"
        report.reason = (
            "this reviewed harness must be started by the workflow provisioner; "
            "candidate code is never started under that identity"
        )
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE
    # Only the reviewed workflow's sudo path may provision accounts.  Running the
# helper directly as root (including in a developer checkout) is refused.
    if not os.environ.get("SUDO_UID"):
        report.status = "refused"
        report.stage = "provisioner"
        report.reason = "invoke only through sudo from the non-root hosted runner"
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE
    try:
        sudo_uid = int(os.environ["SUDO_UID"])
    except ValueError:
        sudo_uid = -1
    if sudo_uid <= 0 or (
        args.runner_uid is not None and sudo_uid != args.runner_uid
    ):
        report.status = "refused"
        report.stage = "provisioner"
        report.reason = "SUDO_UID does not match the non-root runner uid"
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE
    if args.approved_hosted_launch != APPROVED_HOSTED_LAUNCH:
        report.status = "refused"
        report.stage = "hosted-launch"
        report.reason = "explicit approved hosted launch marker is missing"
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE
    if (
        args.hosted_github_actions != "true"
        or args.hosted_runner_environment != "github-hosted"
        or args.hosted_runner_os != "macOS"
        or args.hosted_repository != CANDIDATE_REPOSITORY
    ):
        report.status = "refused"
        report.stage = "hosted-launch"
        report.reason = "not the explicit approved GitHub-hosted macOS launch"
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE

    required = {
        "--candidate-archive": args.candidate_archive,
        "--pins": args.pins,
        "--approved-hosted-launch": args.approved_hosted_launch,
        "--hosted-runner-environment": args.hosted_runner_environment,
        "--hosted-runner-os": args.hosted_runner_os,
        "--hosted-github-actions": args.hosted_github_actions,
        "--hosted-repository": args.hosted_repository,
        "--candidate-sha": args.candidate_sha,
        "--workflow-sha": args.workflow_sha,
        "--provenance": args.provenance,
        "--runner-home": args.runner_home,
        "--runner-uid": args.runner_uid,
        "--runner-rustup-home": args.runner_rustup_home,
        "--runner-cargo-bin": args.runner_cargo_bin,
    }
    missing = [name for name, value in required.items() if value is None]
    if missing:
        report.status = "refused"
        report.stage = "arguments"
        report.reason = f"missing required arguments: {missing}"
        report.blocked.append(report.reason)
        write_report(report_path, report)
        return EXIT_ISOLATION_UNAVAILABLE

    base: Path | None = None
    before: list[tuple] | None = None
    protected_paths: list[Path] = []
    journal = CleanupJournal()
    command_rc = EXIT_GUARD_FAILED
    try:
        if not SANDBOX_EXEC.is_file():
            raise IsolationUnavailable("the OS sandbox launcher is missing")
        sandbox_info = require_ordinary(SANDBOX_EXEC, kind="file", uid=0)
        if sandbox_info.st_mode & 0o022:
            raise IsolationUnavailable(
                "the OS sandbox launcher is group- or world-writable"
            )
        pins_path = canonical_existing(args.pins, kind="file")
        pins = load_trusted_pins(pins_path)
        pin_hash = sha256_file(pins_path)
        provenance = json.loads(
            Path(args.provenance).read_text(encoding="utf-8")
        )
        provenance = validate_provenance(
            provenance,
            candidate_sha=args.candidate_sha,
            workflow_sha=args.workflow_sha,
            pins=pins,
            pin_list_sha256=pin_hash,
        )
        report.provenance = provenance
        report.pins = {
            "candidate_sha": args.candidate_sha,
            "base_sha": provenance.get("base_sha"),
        }
        report.pin_list_sha256 = pin_hash
        if args.toolchain_channel != "1.100.1":
            raise IsolationUnavailable(
                "the toolchain channel is not the reviewed helper pin"
            )

        archive = canonical_existing(args.candidate_archive, kind="file")
        archive_info = archive.lstat()
        if archive_info.st_uid != args.runner_uid:
            raise GuardFailed("candidate archive is not owned by the runner")
        if archive_info.st_mode & 0o022:
            raise GuardFailed("candidate archive is group/world writable")
        if archive_info.st_size > MAX_ARCHIVE_BYTES:
            raise GuardFailed("candidate archive is larger than the bounded limit")
        archive_hash = sha256_file(archive)
        if provenance.get("archive_sha256") != archive_hash:
            raise GuardFailed("candidate archive hash does not match provenance")
        report.archive_sha256 = archive_hash

        parent = canonical_existing(DEFAULT_BASE_PARENT, kind="dir")
        parent_info = parent.lstat()
        if parent_info.st_uid not in (0, args.runner_uid) or (
            parent_info.st_mode & 0o022 and not parent_info.st_mode & stat.S_ISVTX
        ):
            raise IsolationUnavailable("unsafe hosted base parent ownership or mode")
        base = Path(tempfile.mkdtemp(prefix="alloto-d1-hosted-", dir=parent))
        journal.add_path(base)
        os.chmod(base, 0o711)
        runner_home = validate_runner_namespace(
            runner_home=args.runner_home,
            runner_uid=args.runner_uid,
            base=base,
        )

        toolchain_root = base / "toolchain"
        toolchain_root.mkdir(mode=0o711)
        rustup_home = toolchain_root / "rustup"
        copy_tree(args.runner_rustup_home, rustup_home)
        make_readable_tree(rustup_home)
        toolchain_bin = toolchain_root / "bin"
        copy_tree(args.runner_cargo_bin, toolchain_bin)
        make_readable_tree(toolchain_bin)

        build, test = prepare_identities(base, journal)
        protected_paths, protected_file, protected_fresh_dir = prepare_protected_tree(base)
        protected_paths.extend((build.account_home, test.account_home))
        for path in protected_paths:
            mode = 0o700 if path in (build.account_home, test.account_home) else 0o755
            require_ordinary(path, kind="dir", uid=0, mode=mode)
        require_ordinary(protected_file, kind="file", uid=0, mode=0o600)
        before = snapshot(protected_paths)
        scratch = prepare_scratch(test)
        require_ordinary(scratch, kind="dir", uid=test.uid, mode=0o700)
        work = base / "test-work"
        work.mkdir(mode=0o700)
        make_owned_tree(work, uid=test.uid, gid=test.gid)
        require_ordinary(work, kind="dir", uid=test.uid, mode=0o700)
        helper_script = write_probe_script(base)

        test_profile_path = base / "test.sb"
        build_profile_path = base / "build.sb"
        fetch_profile_path = base / "fetch.sb"
        source_profile_path = base / "source.sb"
        denied = [runner_home, Path("/Users")]
        write_private_text(
            test_profile_path,
            sandbox_profile(deny_network=True, denied_roots=denied),
        )
        write_private_text(
            build_profile_path,
            sandbox_profile(deny_network=True, denied_roots=denied),
        )
        write_private_text(
            fetch_profile_path,
            sandbox_profile(deny_network=False, denied_roots=denied),
        )
        write_private_text(
            source_profile_path,
            sandbox_profile(deny_network=True, denied_roots=denied),
        )
        for profile in (
            test_profile_path,
            build_profile_path,
            fetch_profile_path,
            source_profile_path,
        ):
            os.chown(profile, 0, 0)
            os.chmod(profile, 0o444)

        report.stage = "source-import"
        source_dir = base / "source"
        import_candidate_source(
            build=build,
            archive=archive,
            source_dir=source_dir,
            base=base,
            profile=source_profile_path,
        )
        source_env = source_environment(build)
        channel_path = base / "build" / "rust-toolchain.toml"
        return_code, channel_output, _ = run_bounded(
            build,
            ["/bin/cat", source_dir / "rust-toolchain.toml"],
            env=source_env,
            cwd=base,
            profile=source_profile_path,
            destination=channel_path,
            max_bytes=MAX_HELPER_OUTPUT_BYTES,
        )
        channel_text = read_bounded_text(channel_path, max_bytes=MAX_HELPER_OUTPUT_BYTES)
        channel_match = re.search(r'channel\s*=\s*"([^"]+)"', channel_text)
        if return_code != 0 or not channel_match or channel_match.group(1) != args.toolchain_channel:
            raise GuardFailed("candidate toolchain channel is not the reviewed pin")
        manifest_path = base / "build" / "alloto-core-Cargo.toml"
        return_code, _, _ = run_bounded(
            build,
            ["/bin/cat", source_dir / "crates" / "alloto-core" / "Cargo.toml"],
            env=source_env,
            cwd=base,
            profile=source_profile_path,
            destination=manifest_path,
            max_bytes=MAX_HELPER_OUTPUT_BYTES,
        )
        manifest_text = read_bounded_text(manifest_path, max_bytes=MAX_HELPER_OUTPUT_BYTES)
        if return_code != 0 or not re.search(
            r'(?m)^\s*name\s*=\s*"alloto-core"\s*$', manifest_text
        ):
            raise GuardFailed("reviewed source is not the alloto-core package")

        report.stage = "boundary-proof"
        observed = run_boundary_proof(
            test=test,
            scratch=scratch,
            protected_file=protected_file,
            protected_fresh_dir=protected_fresh_dir,
            profile=test_profile_path,
            probe_script=helper_script,
            output=base / "probe.json",
        )
        report.checks["boundary"] = observed
        report.environment_keys = sorted(
            isolated_environment(scratch, user=test.name).keys()
        )

        target_dir = base / "build" / "target"
        target_dir.mkdir(mode=0o700, exist_ok=True)
        os.chown(target_dir, build.uid, build.gid)
        os.chmod(target_dir, 0o700)

        report.stage = "dependency-fetch"
        fetch_dependencies(
            build=build,
            source_dir=source_dir,
            base=base,
            toolchain_bin=toolchain_bin,
            rustup_home=rustup_home,
            target_dir=target_dir,
            channel=args.toolchain_channel,
            fetch_profile=fetch_profile_path,
        )

        report.stage = "build"
        staged, staged_digest, cargo_bytes, artifact_bytes = build_candidate(
            build=build,
            source_dir=source_dir,
            base=base,
            toolchain_bin=toolchain_bin,
            rustup_home=rustup_home,
            target_dir=target_dir,
            channel=args.toolchain_channel,
            build_profile=build_profile_path,
            helper_script=helper_script,
        )
        report.build_sha256 = staged_digest
        report.staged_sha256 = staged_digest
        report.cargo_output_bytes = cargo_bytes
        report.artifact_bytes = artifact_bytes

        report.stage = "list-and-run"
        outputs = base / "test-output"
        list_and_run(
            test=test,
            staged=staged,
            scratch=scratch,
            work=work,
            profile=test_profile_path,
            outputs=outputs,
            report=report,
        )
        require_ordinary(staged, kind="file", uid=0, mode=0o555)
        if sha256_file(staged) != staged_digest:
            raise GuardFailed("the staged executable changed during the suite")
        report.status = "passed"
        report.stage = "complete"
        report.reason = "boundary proved; 21 tests passed with zero failures or refusals"
        command_rc = EXIT_OK
    except (IsolationUnavailable, GuardFailed) as exc:
        report.status = "failed" if before is not None else "refused"
        report.reason = str(exc)
        report.blocked.append(str(exc))
        command_rc = (
            EXIT_TEST_CONTRACT_FAILED
            if report.stage in {"build", "list-and-run"}
            else EXIT_GUARD_FAILED
        )
        if before is None:
            command_rc = EXIT_ISOLATION_UNAVAILABLE
    except (OSError, ValueError, json.JSONDecodeError, subprocess.SubprocessError) as exc:
        report.status = "failed"
        report.reason = f"{type(exc).__name__}: {exc}"
        report.blocked.append(report.reason)
        command_rc = EXIT_GUARD_FAILED
    finally:
        if before is not None and protected_paths:
            try:
                after = snapshot(protected_paths)
                changed = verify_snapshot(before, after)
                report.postcheck = {
                    "unchanged": not changed,
                    "changed": changed,
                }
                if changed:
                    report.status = "failed"
                    report.reason = "synthetic protected tree changed"
                    report.blocked.append(report.reason)
                    command_rc = EXIT_GUARD_FAILED
            except (GuardFailed, OSError) as exc:
                report.postcheck = {
                    "unchanged": False,
                    "changed": [str(exc)],
                }
                report.status = "failed"
                report.reason = f"postcheck could not prove the synthetic tree: {exc}"
                report.blocked.append(report.reason)
                command_rc = EXIT_GUARD_FAILED
        cleanup_errors = journal.rollback()
        report.cleanup = {"errors": cleanup_errors}
        if cleanup_errors:
            report.status = "failed"
            report.reason = "independent cleanup failed: " + ", ".join(cleanup_errors)
            report.blocked.append(report.reason)
            command_rc = EXIT_GUARD_FAILED
        write_report(report_path, report)
    return command_rc


if __name__ == "__main__":
    raise SystemExit(main())