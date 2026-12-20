#!/usr/bin/env python3
"""Dormant D Claude-3p real-disk transaction round-trip trial.

This is not a candidate runner, a D write suite or a native writer. It proves
one fixed, reviewed, compiled test workload can compose the already reviewed
#47/#53 pure transaction primitives over real files inside the *established*
D synthetic sandbox:

1. the established `d_claude_isolation.py --prove-boundary` synthetic proof
   runs first, in this same process and job, so the positive and negative
   filesystem/network boundary is re-checked immediately before the workload;
2. one fixed compiled libtest workload runs under the same reviewed
   `sandbox-exec` profile. It may write only the manifest-pinned synthetic
   configLibrary and backup roots, may read only inside its private synthetic
   tree (the synthetic host home stays read-denied), and may reach only the
   harness's loopback control. An external TEST-NET connection must be denied
   with an explicit errno;
3. that workload stages a durable owner-private (0600) field-only undo
   receipt, replaces the document, reopens from disk, restores the exact
   original bytes, and proves a no-op, a failed write and a stale
   compare-and-swap do not clobber the document. The trusted harness then
   independently re-reads the final profile, the receipts, the undo state and
   the protected snapshot.

The fixture owns exclusive access to its synthetic profile. That is **not** a
native compare-and-swap against a live Claude Desktop process, and it does not
authorise a D write suite, a live writer or any real profile, credential,
network, CLI or restart work.

The workload must already have been compiled by the hosted workflow from the
exact checked-out revision into the fixed artifact report path. This harness
never compiles, downloads, or creates the workload itself, accepts no
candidate, no arbitrary command and no caller path, and refuses outside the
exact GitHub-hosted main context.

Usage:

    python3 -B scripts/tests/d_claude_disk_trial.py --check-manifest
    python3 -B scripts/tests/d_claude_disk_trial.py --prove-disk-round-trip
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import d_claude_isolation as isolation  # noqa: E402
from d1_config_isolation import IsolationUnavailable  # noqa: E402

EXIT_OK = 0
EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3

GuardFailed = isolation.GuardFailed
hosted = isolation.hosted

MANIFEST_PATH = HERE / "d_claude_disk_trial_manifest.json"
# Pinned after review. The manifest also pins the reviewed workload source and
# the exact fixture bytes; the isolation manifest/fixture pins are re-verified.
APPROVED_MANIFEST_SHA256 = "5555c64dedd84cdb115e2919bfe4d9e7ed3e4d1339c753cc37a247b20e2eb952"
REPO_ROOT = HERE.parents[1]
WORKLOAD_SOURCE = Path("crates/alloto-core/src/claude_desktop/transition/disk_trial.rs")
TEST_NAME = "claude_desktop::transition::disk_trial::d_disk_round_trip"
RESULT_MARKER = "ALLOTO_D_CLAUDE_DISK_RESULT "
MAX_MARKER_BYTES = 64 * 1024
MAX_ARTIFACT_REPORT_BYTES = 8 * 1024 * 1024
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
MAX_TRIAL_FILE_BYTES = 1024 * 1024
TRIAL_TIMEOUT_SECONDS = 90
ACCEPT_TIMEOUT_SECONDS = 2.0
EXPLICIT_DENIAL = isolation.EXPLICIT_DENIAL

KIND = "alloto-desktop-d-claude-disk-trial"
WORKLOAD_KIND = "alloto-desktop-d-claude-disk-workload"
EXPECTED_ISOLATION_HARNESS = "d_claude_isolation.py"

# The fixed synthetic profile bytes. They duplicate the reviewed workload's
# constants deliberately: the trusted harness recomputes the hashes and the
# final file independently instead of trusting a workload self-report.
SEED = b"""{
  "inferenceGatewayApiKey": "opaque-placeholder-not-a-credential",
  "inferenceProvider": "gateway",
  "theme": "dark",
  "inferenceModels": [ "claude-previous-model" ],
  "keepTail": true
}
"""
SEED_FIELD = b'[ "claude-previous-model" ]'
APPLIED = b"""{
  "inferenceGatewayApiKey": "opaque-placeholder-not-a-credential",
  "inferenceProvider": "gateway",
  "theme": "dark",
  "inferenceModels": ["claude-a","claude-b"],
  "keepTail": true
}
"""
APPLIED_FIELD = b'["claude-a","claude-b"]'
STALE_FIELD = b'["claude-d"]'
PROFILE_ONLY_MARKERS = (
    b"opaque-placeholder-not-a-credential",
    b"inferenceProvider",
    b"keepTail",
    b'"theme"',
)

PHASES = ("boundary", "apply", "failed_write", "noop", "stale_rejection", "restore")
CHECK_NAMES = {
    "applied_bytes_exact",
    "failed_write_preserved_bytes",
    "noop_wrote_nothing",
    "staged_before_replace",
    "stale_rejection_preserved_bytes",
    "stale_restore_refused",
    "restored_original_bytes",
    "opaque_placeholder_preserved",
    "unrelated_members_preserved",
    "private_permissions_preserved",
    "receipt_field_only",
    "reopened_from_disk",
}
MARKER_KEYS = {
    "schema",
    "kind",
    "status",
    "candidate_execution",
    "write_suite",
    "phases",
    "boundary",
    "checks",
    "receipts",
    "config_bytes",
}
BOUNDARY_EXPECTED = {
    "config_read": "allowed",
    "host_read": EXPLICIT_DENIAL,
    "home_write": EXPLICIT_DENIAL,
    "home_create": EXPLICIT_DENIAL,
    "other_scratch_write": EXPLICIT_DENIAL,
    "loopback": "allowed",
    "external": EXPLICIT_DENIAL,
}
STATE_KEYS = {"schema", "kind", "binding", "live", "last"}
BINDING_KEYS = {
    "identity",
    "incarnation",
    "owner",
    "key_revision",
    "account_revision",
}
RECEIPT_KEYS = {
    "schema",
    "kind",
    "id",
    "predecessor",
    "binding",
    "previous_present",
    "previous_hex",
    "written_hex",
}
FIXED_BINDING = {
    "identity": "synthetic-active",
    "incarnation": 7,
    "owner": "synthetic-account",
    "key_revision": 11,
    "account_revision": 13,
}
SAFE_REPORT_PATH = re.compile(r"^target/[A-Za-z0-9._-]+\.jsonl$")
EXECUTABLE_NAME = re.compile(r"^alloto_core-[0-9a-f]{16}$")
BUILD_DIR_NAME = re.compile(r"^alloto-core-[0-9a-f]{16}$")
RECEIPT_NAME = re.compile(r"^receipt-(\d+)\.json$")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key: {key}")
        result[key] = value
    return result


def _strict_json(text: str) -> object:
    return json.loads(text, object_pairs_hook=_unique_pairs)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _relative_path(value: object, *, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise GuardFailed(f"{label} is not a relative path")
    path = Path(value)
    if (
        path.is_absolute()
        or path.anchor
        or ".." in path.parts
        or any(ord(character) < 32 for character in value)
    ):
        raise GuardFailed(f"{label} is not a safe relative path")
    return path


def _sha256_field(value: object, *, label: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise GuardFailed(f"{label} is not a SHA-256")
    return value


def _hex_field(value: object, *, label: str) -> bytes:
    if (
        not isinstance(value, str)
        or len(value) % 2
        or any(character not in "0123456789abcdef" for character in value)
    ):
        raise GuardFailed(f"{label} is not lowercase hex")
    return bytes.fromhex(value)


def load_manifest(path: Path = MANIFEST_PATH) -> dict:
    if path == MANIFEST_PATH:
        try:
            actual = hosted.sha256_file(path)
        except OSError as exc:
            raise GuardFailed(f"cannot read the fixed D disk manifest: {exc}") from exc
        if actual != APPROVED_MANIFEST_SHA256:
            raise GuardFailed("the fixed D disk manifest changed after review")
    try:
        document = _strict_json(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GuardFailed(f"cannot read the fixed D disk manifest: {exc}") from exc
    if not isinstance(document, dict):
        raise GuardFailed("the D disk manifest is not an object")
    if document.get("schema") != 1:
        raise GuardFailed("the D disk manifest has an unsupported schema")
    if document.get("kind") != KIND:
        raise GuardFailed("the D disk manifest names another lane")
    if document.get("approved") is not True:
        raise GuardFailed("the D disk manifest is not approved")
    if document.get("candidate_execution") is not False:
        raise GuardFailed("the D disk manifest must not authorise candidate execution")
    if document.get("write_suite") is not False:
        raise GuardFailed("the D disk manifest must keep the write suite disabled")

    isolation_manifest = isolation.load_manifest()
    isolation_pins = document.get("isolation")
    if not isinstance(isolation_pins, dict):
        raise GuardFailed("the D disk manifest has no isolation pin")
    if isolation_pins.get("harness") != EXPECTED_ISOLATION_HARNESS:
        raise GuardFailed("the D disk manifest names another isolation harness")
    if isolation_pins.get("manifest_sha256") != isolation.APPROVED_MANIFEST_SHA256:
        raise GuardFailed("the D disk manifest pins another isolation manifest")
    if isolation_pins.get("fixture_sha256") != isolation_manifest["fixture"]["sha256"]:
        raise GuardFailed("the D disk manifest pins another isolation fixture")

    workload = document.get("workload")
    if not isinstance(workload, dict):
        raise GuardFailed("the D disk manifest has no workload pin")
    if _relative_path(workload.get("source"), label="workload source") != WORKLOAD_SOURCE:
        raise GuardFailed("the D disk manifest names another workload source")
    source = REPO_ROOT / WORKLOAD_SOURCE
    try:
        source_hash = hosted.sha256_file(source)
    except OSError as exc:
        raise GuardFailed(f"cannot read the fixed workload source: {exc}") from exc
    if _sha256_field(workload.get("source_sha256"), label="workload source pin") != source_hash:
        raise GuardFailed("the fixed D disk workload source changed after review")
    if workload.get("package") != "alloto-core":
        raise GuardFailed("the D disk manifest names another cargo package")
    if workload.get("package_version") != "0.1.0":
        raise GuardFailed("the D disk manifest names another package version")
    if _relative_path(workload.get("manifest"), label="cargo manifest") != Path(
        "crates/alloto-core/Cargo.toml"
    ):
        raise GuardFailed("the D disk manifest names another cargo manifest")
    if _relative_path(workload.get("source_root"), label="cargo source root") != Path(
        "crates/alloto-core/src/lib.rs"
    ):
        raise GuardFailed("the D disk manifest names another cargo source root")
    if workload.get("test_name") != TEST_NAME:
        raise GuardFailed("the D disk manifest names another fixed workload test")
    report_path = _relative_path(
        workload.get("artifact_report"), label="artifact report"
    )
    if not SAFE_REPORT_PATH.fullmatch(report_path.as_posix()):
        raise GuardFailed("the D disk manifest artifact report path is not fixed")
    if _relative_path(workload.get("target_dir"), label="cargo target dir") != Path("target"):
        raise GuardFailed("the D disk manifest names another cargo target directory")
    if workload.get("profile") != "debug":
        raise GuardFailed("the D disk manifest names another cargo profile")

    fixture = document.get("fixture")
    if not isinstance(fixture, dict):
        raise GuardFailed("the D disk manifest has no fixture pins")
    if _sha256_field(fixture.get("seed_sha256"), label="seed pin") != _sha256_bytes(SEED):
        raise GuardFailed("the D disk manifest seed bytes are not the reviewed bytes")
    if (
        _sha256_field(fixture.get("applied_sha256"), label="applied pin")
        != _sha256_bytes(APPLIED)
    ):
        raise GuardFailed("the D disk manifest applied bytes are not the reviewed bytes")
    if _hex_field(fixture.get("seed_field_hex"), label="seed field") != SEED_FIELD:
        raise GuardFailed("the D disk manifest seed field is not the reviewed value")
    if (
        _hex_field(fixture.get("applied_field_hex"), label="applied field")
        != APPLIED_FIELD
    ):
        raise GuardFailed("the D disk manifest applied field is not the reviewed value")
    if _hex_field(fixture.get("stale_field_hex"), label="stale field") != STALE_FIELD:
        raise GuardFailed("the D disk manifest stale field is not the reviewed value")

    allowed = document.get("allowed")
    if not isinstance(allowed, dict):
        raise GuardFailed("the D disk manifest has no allowed paths")
    config_library = _relative_path(
        allowed.get("config_library"), label="allowed configLibrary"
    )
    backup_root = _relative_path(allowed.get("backup_root"), label="allowed backup root")
    if config_library != Path(".config/Claude-3p/configLibrary"):
        raise GuardFailed("the D disk manifest allows another configLibrary")
    if backup_root != Path(".alloto/backups/Claude-3p/configLibrary"):
        raise GuardFailed("the D disk manifest allows another backup root")
    if (
        config_library == backup_root
        or config_library in backup_root.parents
        or backup_root in config_library.parents
    ):
        raise GuardFailed("the allowed configLibrary and backup roots overlap")
    if allowed.get("config_file") != "inferenceModels.json":
        raise GuardFailed("the D disk manifest names another config file")

    protected = document.get("protected")
    if not isinstance(protected, dict):
        raise GuardFailed("the D disk manifest has no protected paths")
    if _relative_path(
        protected.get("synthetic_host_home"), label="synthetic host home"
    ) != Path("synthetic-host-home"):
        raise GuardFailed("the D disk manifest names another synthetic host home")
    home_read_deny_dirs = protected.get("home_read_deny_dirs")
    if not isinstance(home_read_deny_dirs, list) or not home_read_deny_dirs:
        raise GuardFailed("the D disk manifest has no home read-deny directories")
    for index, value in enumerate(home_read_deny_dirs):
        path = _relative_path(value, label=f"home read-deny directory {index}")
        if path == Path(".") or config_library.is_relative_to(path):
            raise GuardFailed("a home read-deny directory contains the allowed configLibrary")
    for label, values in (
        ("home canary", protected.get("home_canaries")),
        ("host canary", protected.get("host_canaries")),
    ):
        if not isinstance(values, list) or not values:
            raise GuardFailed(f"the D disk manifest has no {label} paths")
        for index, value in enumerate(values):
            _relative_path(value, label=f"{label} {index}")

    network = document.get("network")
    if not isinstance(network, dict):
        raise GuardFailed("the D disk manifest has no network contract")
    if network.get("loopback") != "allowed":
        raise GuardFailed("the D disk manifest does not allow the loopback control")
    if network.get("external_host") != "192.0.2.1":
        raise GuardFailed("the D disk manifest names another external control host")
    if network.get("external_port") != 9:
        raise GuardFailed("the D disk manifest names another external control port")
    if network.get("external") != "denied":
        raise GuardFailed("the D disk manifest does not deny external runtime network")

    trial = document.get("trial")
    if not isinstance(trial, dict):
        raise GuardFailed("the D disk manifest has no trial contract")
    if trial.get("isolation_env") != "ALLOTO_D_CLAUDE_ISOLATION_TRIAL":
        raise GuardFailed("the D disk manifest does not reuse the established isolation env")
    if trial.get("disk_env") != "ALLOTO_D_CLAUDE_DISK_TRIAL":
        raise GuardFailed("the D disk manifest names another disk trial env")
    return document


def require_disk_trial(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> None:
    """Reuse the established hosted gate, then require the disk opt-in."""
    isolation.require_hosted_trial(environ=environ, platform=platform, euid=euid)
    env = dict(os.environ if environ is None else environ)
    if env.get("ALLOTO_D_CLAUDE_DISK_TRIAL") != "1":
        raise IsolationUnavailable(
            "the disk round trip is only an input-free hosted macOS trial from main"
        )


def _read_private(path: Path, *, max_bytes: int) -> bytes:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o600
            or info.st_nlink != 1
        ):
            raise GuardFailed("a trial file is not an owner-private single-link 0600 file")
        if info.st_size > max_bytes:
            raise GuardFailed("a trial file exceeded its bound")
        data = os.read(descriptor, max_bytes + 1)
    finally:
        os.close(descriptor)
    if len(data) > max_bytes:
        raise GuardFailed("a trial file exceeded its bound")
    return data


def _require_regular_owned(path: Path, *, label: str, max_bytes: int) -> os.stat_result:
    try:
        info = path.lstat()
    except OSError as exc:
        raise GuardFailed(f"cannot inspect {label}: {exc}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise GuardFailed(f"{label} is not a regular file")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o022:
        raise GuardFailed(f"{label} is not owner-controlled")
    if info.st_size <= 0 or info.st_size > max_bytes:
        raise GuardFailed(f"{label} has an unexpected size")
    return info


def select_workload(manifest: dict, *, repo_root: Path = REPO_ROOT) -> Path:
    """Select the single fixed, sealed Cargo lib-test artifact for the workload."""
    workload = manifest["workload"]
    target_dir = repo_root / workload["target_dir"]
    report_path = repo_root / workload["artifact_report"]
    info = _require_regular_owned(
        report_path, label="the cargo artifact report", max_bytes=MAX_ARTIFACT_REPORT_BYTES
    )
    if Path(os.path.realpath(report_path)) != report_path:
        raise GuardFailed("the cargo artifact report resolves elsewhere")
    if info.st_nlink != 1:
        raise GuardFailed("the cargo artifact report is not a single link")
    text = report_path.read_text(encoding="utf-8", errors="strict")
    rows = hosted.parse_compiler_artifacts(text)

    package_dir = repo_root / "crates/alloto-core"
    expected_package_id = f"path+{package_dir.as_uri()}#{workload['package_version']}"
    expected_manifest = str(package_dir / "Cargo.toml")
    expected_source = str(package_dir / "src/lib.rs")
    matches: list[dict] = []
    for row in rows:
        target = row.get("target")
        profile = row.get("profile")
        if not isinstance(target, dict) or not isinstance(profile, dict):
            continue
        if target.get("name") not in {"alloto-core", "alloto_core"}:
            continue
        kinds = target.get("kind")
        if not isinstance(kinds, list) or "lib" not in kinds or profile.get("test") is not True:
            continue
        matches.append(row)
    if len(matches) != 1:
        raise GuardFailed(
            "expected exactly one alloto-core profile.test compiler artifact, "
            f"got {len(matches)}"
        )
    row = matches[0]
    target = row["target"]
    if row.get("package_id") != expected_package_id:
        raise GuardFailed("the compiler artifact is not the exact reviewed cargo package")
    if row.get("manifest_path") != expected_manifest:
        raise GuardFailed("the compiler artifact manifest is not the alloto-core crate")
    if target.get("src_path") != expected_source:
        raise GuardFailed("the compiler artifact source is not alloto-core's lib.rs")
    executable = row.get("executable")
    if not isinstance(executable, str) or not executable:
        raise GuardFailed("the compiler artifact has no executable")
    path = hosted.lexical_under(executable, target_dir)
    if not EXECUTABLE_NAME.fullmatch(path.name):
        raise GuardFailed("the compiler artifact is not the expected workload executable name")
    parent = path.parent
    in_deps = parent == target_dir / workload["profile"] / "deps"
    in_layout = (
        parent.name == "out"
        and BUILD_DIR_NAME.fullmatch(parent.parent.name) is not None
        and parent.parent.parent == target_dir / workload["profile"] / "build"
    )
    if not (in_deps or in_layout):
        raise GuardFailed("the compiler artifact is not under the fixed cargo output layout")
    info = _require_regular_owned(
        path, label="the fixed workload executable", max_bytes=MAX_EXECUTABLE_BYTES
    )
    if not stat.S_IMODE(info.st_mode) & 0o111:
        raise GuardFailed("the fixed workload executable is not executable")
    if Path(os.path.realpath(path)) != path:
        raise GuardFailed("the fixed workload executable resolves elsewhere")
    try:
        isolation.reject_redirected_components(repo_root, path)
    except GuardFailed:
        raise
    except OSError as exc:
        raise GuardFailed(f"cannot inspect the fixed workload executable: {exc}") from exc
    return path


def parse_workload_output(stdout: str) -> dict:
    if len(stdout) > MAX_MARKER_BYTES:
        raise GuardFailed("the workload output exceeded its bound")
    # libtest writes "test <name> ... " without a newline and, under
    # --nocapture, the workload's marker follows on that same line. Locate the
    # marker by substring and decode exactly one JSON value from it.
    if stdout.count(RESULT_MARKER) != 1:
        raise GuardFailed("the workload did not emit exactly one fixed result marker")
    if f"test {TEST_NAME} ... " not in stdout:
        raise GuardFailed("the fixed workload test did not run")
    if "test result: ok. 1 passed;" not in stdout:
        raise GuardFailed("the libtest footer did not report exactly one passing test")
    if "FAILED" in stdout or "panicked" in stdout:
        raise GuardFailed("the workload reported a failure")
    offset = stdout.index(RESULT_MARKER) + len(RESULT_MARKER)
    try:
        report, _ = json.JSONDecoder(object_pairs_hook=_unique_pairs).raw_decode(
            stdout[offset:]
        )
    except (ValueError, RecursionError) as exc:
        raise GuardFailed(f"the workload marker is not strict JSON: {exc}") from exc
    if not isinstance(report, dict):
        raise GuardFailed("the workload marker is not an object")
    if set(report) != MARKER_KEYS:
        raise GuardFailed("the workload marker keys are not the fixed contract")
    if report.get("schema") != 1 or report.get("kind") != WORKLOAD_KIND:
        raise GuardFailed("the workload marker names another lane")
    if report.get("status") != "passed":
        raise GuardFailed("the workload did not report a hosted pass")
    if report.get("candidate_execution") is not False:
        raise GuardFailed("the workload marker must not claim candidate execution")
    if report.get("write_suite") is not False:
        raise GuardFailed("the workload marker must keep the write suite disabled")
    if report.get("phases") != list(PHASES):
        raise GuardFailed("the workload did not run the fixed phase list")
    boundary = report.get("boundary")
    if not isinstance(boundary, dict) or set(boundary) != set(BOUNDARY_EXPECTED):
        raise GuardFailed("the workload boundary map is not the fixed contract")
    for name, expected in BOUNDARY_EXPECTED.items():
        if not isolation._outcome_matches(expected, boundary.get(name)):
            raise GuardFailed(f"the workload boundary outcome for {name} is not accepted")
    checks = report.get("checks")
    if not isinstance(checks, dict) or set(checks) != CHECK_NAMES:
        raise GuardFailed("the workload checks are not the fixed contract")
    if not all(value is True for value in checks.values()):
        raise GuardFailed("a fixed workload check did not pass")
    if report.get("receipts") != 2:
        raise GuardFailed("the workload did not persist exactly two receipts")
    if report.get("config_bytes") != len(SEED):
        raise GuardFailed("the restored profile length is not the fixed fixture length")
    return report


def _verify_binding(value: object) -> None:
    if not isinstance(value, dict) or set(value) != BINDING_KEYS:
        raise GuardFailed("a trial binding is not the fixed contract")
    for name, expected in FIXED_BINDING.items():
        if value.get(name) != expected:
            raise GuardFailed("a trial binding is not the fixed synthetic binding")


def verify_trial_state(paths: dict, manifest: dict) -> dict:
    config = paths["config_file"]
    final = _read_private(config, max_bytes=MAX_TRIAL_FILE_BYTES)
    if final != SEED:
        raise GuardFailed("the restored profile is not the exact original bytes")
    if _sha256_bytes(final) != manifest["fixture"]["seed_sha256"]:
        raise GuardFailed("the restored profile does not match the pinned seed hash")
    info = config.lstat()
    if stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid():
        raise GuardFailed("the restored profile is not owner-private 0600")

    config_entries = sorted(entry.name for entry in paths["config_library"].iterdir())
    if config_entries != ["inferenceModels.json"]:
        raise GuardFailed("the configLibrary does not contain exactly the fixed profile")

    entries = sorted(paths["backup_root"].iterdir(), key=lambda entry: entry.name)
    names = [entry.name for entry in entries]
    receipts = []
    for entry in entries:
        if RECEIPT_NAME.fullmatch(entry.name):
            receipts.append(entry)
        elif entry.name not in {"state.json", "sequence"}:
            raise GuardFailed("the backup root contains an unexpected entry")
        if entry.is_symlink() or entry.is_dir():
            raise GuardFailed("the backup root contains a redirected entry")
        info = entry.lstat()
        if stat.S_IMODE(info.st_mode) != 0o600 or info.st_uid != os.geteuid():
            raise GuardFailed("a backup entry is not owner-private 0600")
    if names != sorted(["sequence", "state.json"] + [entry.name for entry in receipts]):
        raise GuardFailed("the backup root entries are not the fixed set")
    if len(receipts) != 2:
        raise GuardFailed("the backup root does not contain exactly two receipts")

    pairs = set()
    ids = set()
    for entry in receipts:
        raw = _read_private(entry, max_bytes=MAX_TRIAL_FILE_BYTES)
        for marker in PROFILE_ONLY_MARKERS:
            if marker in raw:
                raise GuardFailed("a receipt contains profile-only bytes")
        try:
            document = _strict_json(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise GuardFailed(f"a receipt is not strict JSON: {exc}") from exc
        if not isinstance(document, dict) or set(document) != RECEIPT_KEYS:
            raise GuardFailed("a receipt is not the fixed field-only contract")
        if document.get("schema") != 1 or document.get("kind") != WORKLOAD_KIND:
            raise GuardFailed("a receipt names another lane")
        _verify_binding(document.get("binding"))
        previous_present = document.get("previous_present")
        if previous_present is not True:
            raise GuardFailed("a fixed receipt lost the present previous field")
        previous = _hex_field(document.get("previous_hex"), label="receipt previous field")
        written = _hex_field(document.get("written_hex"), label="receipt written field")
        if previous not in {SEED_FIELD, APPLIED_FIELD}:
            raise GuardFailed("a receipt did not capture a fixed previous field")
        predecessor = document.get("predecessor")
        if predecessor is not None and not isinstance(predecessor, int):
            raise GuardFailed("a receipt predecessor is not an id")
        receipt_id = document.get("id")
        if not isinstance(receipt_id, int) or receipt_id < 1:
            raise GuardFailed("a receipt id is invalid")
        ids.add(receipt_id)
        pairs.add((previous, written))
    if ids != {1, 2}:
        raise GuardFailed("the persisted receipt ids are not the fixed set")
    if pairs != {(SEED_FIELD, APPLIED_FIELD), (APPLIED_FIELD, STALE_FIELD)}:
        raise GuardFailed("the persisted receipt field bytes are not the fixed pairs")

    state_raw = _read_private(paths["state_file"], max_bytes=MAX_TRIAL_FILE_BYTES)
    try:
        state = _strict_json(state_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise GuardFailed(f"the undo state is not strict JSON: {exc}") from exc
    if not isinstance(state, dict) or set(state) != STATE_KEYS:
        raise GuardFailed("the undo state is not the fixed contract")
    if state.get("schema") != 1 or state.get("kind") != WORKLOAD_KIND:
        raise GuardFailed("the undo state names another lane")
    _verify_binding(state.get("binding"))
    if state.get("live") is not None:
        raise GuardFailed("the restored undo pointer is not cleared")
    if state.get("last") != 4:
        raise GuardFailed("the final undo commit id is not the fixed value")

    sequence_raw = _read_private(paths["sequence"], max_bytes=MAX_TRIAL_FILE_BYTES)
    try:
        sequence = int(sequence_raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise GuardFailed(f"the transaction sequence is not an id: {exc}") from exc
    if sequence != 4 or state.get("last") != sequence:
        raise GuardFailed("the transaction sequence is not the fixed value")

    return {
        "receipts": {"count": 2, "ids": sorted(ids), "field_only": True, "mode": "0600"},
        "config": {
            "sha256": _sha256_bytes(final),
            "bytes": len(final),
            "mode": "0600",
        },
    }


def _prepare_tree(manifest: dict) -> dict:
    base = Path(
        tempfile.mkdtemp(prefix="alloto-d-claude-", dir=isolation.DEFAULT_PARENT)
    )
    try:
        return _populate_tree(base, manifest)
    except BaseException:
        shutil.rmtree(base, ignore_errors=True)
        raise


def _populate_tree(base: Path, manifest: dict) -> dict:
    isolation._validate_private_parent(base)
    home = isolation._private_dir(base / "home")
    host = isolation._private_dir(base / manifest["protected"]["synthetic_host_home"])
    config_library = isolation._private_dir(home / manifest["allowed"]["config_library"])
    backup_root = isolation._private_dir(home / manifest["allowed"]["backup_root"])
    other_scratch = isolation._private_dir(base / "other-scratch")
    run_dir = isolation._private_dir(base / "run")
    isolation._private_dir(home / "tmp")
    for directory in (
        home / ".ssh",
        home / ".claude",
        home / ".config" / "Claude",
        host / ".ssh",
        host / ".config" / "Claude-3p" / "configLibrary",
    ):
        isolation._private_dir(directory)
    for relative in manifest["protected"]["home_canaries"]:
        isolation._write_private(home / relative, b"synthetic-home-canary\n")
    for relative in manifest["protected"]["host_canaries"]:
        isolation._write_private(host / relative, b"synthetic-host-canary\n")
    config_file = config_library / manifest["allowed"]["config_file"]
    state_file = backup_root / "state.json"
    sequence = backup_root / "sequence"
    for path in (
        home,
        host,
        config_library,
        backup_root,
        other_scratch,
        run_dir,
        home / "tmp",
        config_file,
        state_file,
        sequence,
    ):
        isolation.reject_redirected_components(base, path)
    if any(config_library.iterdir()) or any(backup_root.iterdir()):
        raise GuardFailed("a synthetic writable root was not empty")
    return {
        "base": base,
        "home": home,
        "host": host,
        "config_library": config_library,
        "backup_root": backup_root,
        "other_scratch": other_scratch,
        "run_dir": run_dir,
        "config_file": config_file,
        "state_file": state_file,
        "sequence": sequence,
    }


def prove_disk_round_trip(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> dict:
    require_disk_trial(environ=environ, platform=platform, euid=euid)
    manifest = load_manifest()

    # 1. The established positive/negative boundary proof, in this same run and
    #    before the workload. Nothing below runs if it fails.
    boundary_proof = isolation.prove_boundary(
        environ=environ, platform=platform, euid=euid
    )
    if boundary_proof.get("status") != "passed":
        raise GuardFailed("the established D synthetic boundary proof did not pass")
    if boundary_proof.get("candidate_execution") is not False:
        raise GuardFailed("the boundary proof unexpectedly authorised candidate execution")
    if boundary_proof.get("write_suite") is not False:
        raise GuardFailed("the boundary proof unexpectedly enabled the write suite")

    executable = select_workload(manifest)
    manifest_sha256 = hosted.sha256_file(MANIFEST_PATH)
    old_umask = os.umask(0o077)
    paths = None
    listener = None
    try:
        paths = _prepare_tree(manifest)
        listener, port = isolation._loopback_listener()
        profile = paths["run_dir"] / "enforcing.sb"
        profile.write_text(
            isolation.build_profile(
                config_library=paths["config_library"],
                backup_root=paths["backup_root"],
                synthetic_host_home=paths["host"],
                home_read_deny_dirs=[
                    paths["home"] / relative
                    for relative in manifest["protected"]["home_read_deny_dirs"]
                ],
                loopback_port=port,
            ),
            encoding="utf-8",
        )
        isolation.reject_redirected_components(paths["base"], profile)

        protected_paths = [
            paths["host"],
            paths["home"],
            paths["other_scratch"],
        ]
        writable_subtrees = [paths["config_library"], paths["backup_root"]]
        before = isolation.snapshot_excluding(protected_paths, writable_subtrees)

        env = {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            "HOME": str(paths["home"]),
            "CLAUDE_CONFIG_DIR": str(paths["config_library"]),
            "CLAUDE_DESKTOP_CONFIG_DIR": str(paths["home"] / ".config" / "Claude-3p"),
            "TMPDIR": str(paths["home"] / "tmp"),
            "ALLOTO_D_CLAUDE_DISK_TRIAL": "1",
            "ALLOTO_D_CLAUDE_DISK_ROOT": str(paths["base"]),
            "ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT": str(port),
        }
        command = [
            str(isolation.SANDBOX_EXEC),
            "-f",
            str(profile),
            str(executable),
            "--exact",
            TEST_NAME,
            "--test-threads=1",
            "--nocapture",
        ]
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                env=env,
                cwd=str(paths["run_dir"]),
                timeout=TRIAL_TIMEOUT_SECONDS,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise GuardFailed(f"could not run the fixed D disk workload: {exc}") from exc
        if completed.returncode != 0:
            raise GuardFailed(
                f"the fixed D disk workload exited {completed.returncode}: "
                f"{completed.stderr.strip()[:200]}"
            )
        if completed.stderr.strip():
            raise GuardFailed(
                f"the fixed D disk workload wrote to stderr: "
                f"{completed.stderr.strip()[:200]}"
            )
        report = parse_workload_output(completed.stdout)

        try:
            listener.settimeout(ACCEPT_TIMEOUT_SECONDS)
            connection, _ = listener.accept()
        except OSError as exc:
            raise GuardFailed(
                "the workload's allowed loopback control did not connect"
            ) from exc
        connection.close()

        changed = hosted.verify_snapshot(
            before,
            isolation.snapshot_excluding(protected_paths, writable_subtrees),
        )
        if changed:
            raise GuardFailed(f"the protected synthetic tree changed: {changed}")

        state = verify_trial_state(paths, manifest)

        return {
            "schema": 1,
            "kind": KIND,
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": manifest_sha256,
            "workload": {
                "source_sha256": manifest["workload"]["source_sha256"],
                "test_name": TEST_NAME,
                "executable_sha256": hosted.sha256_file(executable),
                "executable_bytes": executable.lstat().st_size,
            },
            "isolation_proof": {
                "status": boundary_proof["status"],
                "manifest_sha256": boundary_proof["manifest_sha256"],
                "fixture_sha256": boundary_proof["fixture_sha256"],
                "checks": boundary_proof["checks"],
            },
            "boundary": report["boundary"],
            "checks": report["checks"],
            "receipts": state["receipts"],
            "config": state["config"],
            "postcheck": {"unchanged": True},
        }
    finally:
        if listener is not None:
            listener.close()
        if paths is not None:
            shutil.rmtree(paths["base"], ignore_errors=True)
        os.umask(old_umask)


def main(
    argv: list[str] | None = None,
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Dormant D Claude-3p real-disk round trip; no candidate or command."
    )
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--check-manifest",
        action="store_true",
        help="verify the fixed workload, fixture and isolation pins without executing anything",
    )
    modes.add_argument(
        "--prove-disk-round-trip",
        action="store_true",
        help="run the input-free hosted macOS trial; refuses everywhere else",
    )
    args = parser.parse_args(argv)

    if args.check_manifest:
        try:
            manifest = load_manifest()
        except GuardFailed as exc:
            print(f"FAILED: {exc}", file=sys.stderr)
            return EXIT_GUARD_FAILED
        print(
            json.dumps(
                {
                    "schema": 1,
                    "kind": "alloto-desktop-d-claude-disk-manifest",
                    "status": "approved",
                    "candidate_execution": manifest["candidate_execution"],
                    "write_suite": manifest["write_suite"],
                    "workload_source_sha256": manifest["workload"]["source_sha256"],
                    "seed_sha256": manifest["fixture"]["seed_sha256"],
                    "isolation_manifest_sha256": manifest["isolation"]["manifest_sha256"],
                    "manifest_sha256": hosted.sha256_file(MANIFEST_PATH),
                },
                sort_keys=True,
            )
        )
        return EXIT_OK

    if not args.prove_disk_round_trip:
        print(
            "REFUSED: dormant D disk foundation. No candidate, arbitrary command "
            "or D write suite is accepted; the round trip is a hosted trial only.",
            file=sys.stderr,
        )
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        report = prove_disk_round_trip(
            environ=environ, platform=platform, euid=euid
        )
    except IsolationUnavailable as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return EXIT_ISOLATION_UNAVAILABLE
    except (GuardFailed, OSError, ValueError) as exc:
        print(f"FAILED: {exc}", file=sys.stderr)
        return EXIT_GUARD_FAILED
    print(json.dumps(report, indent=2, sort_keys=True))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
