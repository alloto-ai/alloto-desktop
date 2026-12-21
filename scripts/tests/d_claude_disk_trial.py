#!/usr/bin/env python3
"""Dormant D Claude-3p real-disk transaction round-trip trial.

This is not a candidate runner, a D write suite or a native writer. It proves
one fixed, reviewed, compiled test workload can compose the already reviewed
#47/#53 pure transaction primitives over real files inside a separately scoped
D disk sandbox:

1. the established `d_claude_isolation.py --prove-boundary` synthetic proof
   runs first, unchanged, in this same process and job;
2. the verified pinned Rust toolchain from #40 is downloaded, checked against
   its reviewed hashes, installed from the verified archive, and its actual
   `rustc`/`cargo` identity is checked before use. The fixed workload is built
   from the locked graph into a new empty target directory, and the exact
   same-run artifact is sealed and re-verified before launch;
3. the one fixed compiled libtest workload runs under a separate read-allowlist
   `sandbox-exec` profile. Only the harness-created scratch, the fixed trusted
   runtime files are readable. A live synthetic sibling control is outside all
   read allows and has no special deny. The workload derives its root only from
   the harness-created working directory and requires an OS open denial before
   any create attempt or connection. The profile grants no network of any kind:
   the workload must observe an explicit sandbox denial of the live synthetic
   loopback listener (proven live independently before launch) and of the fixed
   non-service external control before it writes. Writes are allowed only in
   the manifest-pinned synthetic configLibrary and backup roots;
4. the workload stages a durable owner-private (0600) field-only undo receipt,
   replaces the document, reopens from disk, restores the exact original bytes,
   and proves a failed staged backup, a no-op and a stale compare-and-swap do
   not clobber the document. The trusted harness then independently re-reads
   the final profile, receipts, undo state, read control, sealed artifact and
   protected snapshot.

The fixture owns exclusive access to its synthetic profile. That is **not** a
native compare-and-swap against a live Claude Desktop process, and it does not
authorise a D write suite, a live writer or any real profile, credential,
network, CLI or restart work.

This harness accepts no candidate, no arbitrary command and no caller path. It
refuses outside the exact GitHub-hosted main context. If the strict read
allowlist cannot be observed, the workload never writes; there is no fallback
to the permissive #50 profile.

The explicit diagnostic-only `--probe-startup` mode reuses the same gates,
verified toolchain, build, seal and stage machinery, then runs the exact sealed
binary with the fixed libtest `--list --exact` selection under the same read
allowlist with every file write and all network denied. It never runs the test
body, writes no fixture, independently snapshots and rechecks the full private
synthetic tree, and reports only capped redacted diagnostic fields. It never chains
into the disk round trip.

Usage:

    python3 -B scripts/tests/d_claude_disk_trial.py --check-manifest
    python3 -B scripts/tests/d_claude_disk_trial.py --prove-disk-round-trip
    python3 -B scripts/tests/d_claude_disk_trial.py --probe-startup
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import platform as platform_module
import re
import selectors
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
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
# Pinned after review. The manifest pins the workload source, the fixture bytes,
# the reused #40 toolchain pins and the established isolation manifest/fixture.
APPROVED_MANIFEST_SHA256 = "5b2c6982c466af677dafd33a3affc6b510471b1ea1325980c98455b6342f4e23"
REPO_ROOT = HERE.parents[1]
WORKLOAD_SOURCE = Path("crates/alloto-core/src/claude_desktop/transition/disk_trial.rs")
TOOLCHAIN_SOURCE = Path("scripts/tests/d1_toolchain_preflight.py")
TEST_NAME = "claude_desktop::transition::disk_trial::d_disk_round_trip"
RESULT_MARKER = "ALLOTO_D_CLAUDE_DISK_RESULT "
PROGRESS_MARKER = b"ALLOTO_D_CLAUDE_DISK_PHASE "
PROGRESS_PHASES = (
    b"entered",
    b"startup-verified",
    b"read-boundary-verified",
    b"boundary-verified",
    b"completed",
)
MAX_MARKER_BYTES = 64 * 1024
MAX_EXECUTABLE_BYTES = 512 * 1024 * 1024
MAX_TRIAL_FILE_BYTES = 1024 * 1024
MAX_BUILD_OUTPUT = 16 * 1024 * 1024
BUILD_TIMEOUT_SECONDS = 1800
TRIAL_TIMEOUT_SECONDS = 90
ACCEPT_TIMEOUT_SECONDS = 2.0
EXPLICIT_DENIAL = isolation.EXPLICIT_DENIAL

KIND = "alloto-desktop-d-claude-disk-trial"
WORKLOAD_KIND = "alloto-desktop-d-claude-disk-workload"
EXPECTED_ISOLATION_HARNESS = "d_claude_isolation.py"
READ_CONTROL_BYTES = b"synthetic-read-control\n"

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
  "inferenceModels": [{"behavesAs":"claude-official","name":"claude-a"},"claude-b"],
  "keepTail": true
}
"""
APPLIED_FIELD = b'[{"behavesAs":"claude-official","name":"claude-a"},"claude-b"]'
STALE_FIELD = b'[{"behavesAs":"claude-official","name":"claude-d"}]'
PROFILE_ONLY_MARKERS = (
    b"opaque-placeholder-not-a-credential",
    b"inferenceProvider",
    b"keepTail",
    b'"theme"',
)

PHASES = (
    "confinement",
    "apply",
    "staged_backup_failure",
    "noop",
    "stale_rejection",
    "restore",
    "unannotated_noop",
    "reapply_annotated",
    "unannotated_restore",
)
CHECK_NAMES = {
    "confinement_observed_before_write",
    "applied_bytes_exact",
    "staged_backup_failure_preserved_bytes",
    "noop_wrote_nothing",
    "staged_before_replace",
    "stale_rejection_preserved_bytes",
    "stale_undo_token_change_verified",
    "rejected_receipt_field_mismatch_refused",
    "restored_original_bytes",
    "opaque_placeholder_preserved",
    "unrelated_members_preserved",
    "private_permissions_preserved",
    "receipt_field_only",
    "reopened_from_disk",
    "unannotated_without_receipt_noop",
    "annotated_reapply_bytes_exact",
    "unannotated_restore_bytes_exact",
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
    "scratch_read": "allowed",
    "read_control": EXPLICIT_DENIAL,
    "host_read": EXPLICIT_DENIAL,
    "home_write": EXPLICIT_DENIAL,
    "home_create": EXPLICIT_DENIAL,
    "other_scratch_write": EXPLICIT_DENIAL,
    # The compiled write process has no network allowance, not even loopback.
    "loopback": EXPLICIT_DENIAL,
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
EXECUTABLE_NAME = re.compile(r"^alloto_core-([0-9a-f]{16})$")
BUILD_CRATE_NAME = "alloto-core"
BUILD_DIR_NAME = re.compile(r"^[0-9a-f]{16}$")
RECEIPT_NAME = re.compile(r"^receipt-(\d+)\.json$")
FIXED_SEALED_PATH = Path("sealed/workload")
FIXED_READ_CONTROL = Path("read-control/canary")
FIXED_SCRATCH_NAME = "scratch"
FIXED_FEATURE = "d-disk-trial"
PROBE_ENV = "ALLOTO_D_CLAUDE_DISK_PROBE"
PROBE_MODE = "startup-probe"
PROBE_PROFILE_NAME = "probe.sb"
PROBE_LIST_ARGS = ("--list", "--exact", TEST_NAME)
# libtest's pretty --list output for exactly the one fixed test. Any extra
# output, summary count or log line is rejected rather than echoed.
PROBE_EXPECTED_LISTING = f"{TEST_NAME}: test\n\n1 test, 0 benchmarks\n"
MAX_PROBE_OUTPUT_BYTES = 4 * 1024
PROBE_PIPE_READ_BYTES = 64 * 1024
PROBE_POLL_SECONDS = 0.25
PROBE_STOP_TIMEOUT_SECONDS = 5
PROBE_SETUP_TERMINATION = "setup-error"
PROBE_SETUP_PHASES = (
    "guard",
    "manifest",
    "boundary",
    "toolchain",
    "build",
    "stage",
    "seal",
    "profile",
    "read-control",
    "snapshot",
    "launch",
    "report",
    "cleanup",
)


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

    toolchain = document.get("toolchain")
    if not isinstance(toolchain, dict):
        raise GuardFailed("the D disk manifest has no toolchain pin")
    if _relative_path(toolchain.get("source"), label="toolchain source") != TOOLCHAIN_SOURCE:
        raise GuardFailed("the D disk manifest names another toolchain source")
    try:
        toolchain_source_hash = hosted.sha256_file(REPO_ROOT / TOOLCHAIN_SOURCE)
    except OSError as exc:
        raise GuardFailed(f"cannot read the reused #40 toolchain source: {exc}") from exc
    if _sha256_field(
        toolchain.get("source_sha256"), label="toolchain source pin"
    ) != toolchain_source_hash:
        raise GuardFailed("the reused #40 toolchain source changed after review")
    for field in (
        "rust_version",
        "host_triple",
        "rustc_commit",
        "cargo_commit",
    ):
        if not isinstance(toolchain.get(field), str) or not toolchain.get(field):
            raise GuardFailed(f"the D disk manifest toolchain {field} is missing")
    _sha256_field(toolchain.get("channel_sha256"), label="toolchain channel pin")
    _sha256_field(toolchain.get("archive_sha256"), label="toolchain archive pin")
    components = toolchain.get("components")
    if (
        not isinstance(components, list)
        or not components
        or not all(isinstance(value, str) and value for value in components)
    ):
        raise GuardFailed("the D disk manifest toolchain components are malformed")

    workload = document.get("workload")
    if not isinstance(workload, dict):
        raise GuardFailed("the D disk manifest has no workload pin")
    if _relative_path(workload.get("source"), label="workload source") != WORKLOAD_SOURCE:
        raise GuardFailed("the D disk manifest names another workload source")
    try:
        source_hash = hosted.sha256_file(REPO_ROOT / WORKLOAD_SOURCE)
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
    if workload.get("feature") != FIXED_FEATURE:
        raise GuardFailed("the D disk manifest names another private test feature")
    if _relative_path(workload.get("sealed"), label="sealed path") != FIXED_SEALED_PATH:
        raise GuardFailed("the D disk manifest names another sealed artifact path")
    if (
        _relative_path(workload.get("read_control"), label="read control")
        != FIXED_READ_CONTROL
    ):
        raise GuardFailed("the D disk manifest names another read control")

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
    if (
        _sha256_field(
            fixture.get("read_control_sha256"), label="read control pin"
        )
        != _sha256_bytes(READ_CONTROL_BYTES)
    ):
        raise GuardFailed("the D disk manifest read control bytes are not reviewed")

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
    if network.get("loopback") != "denied":
        raise GuardFailed("the D disk manifest does not deny the loopback control")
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


def load_toolchain(manifest: dict):
    """Import the reviewed #40 toolchain module and bind its exact pins."""
    pin = manifest["toolchain"]
    source = _relative_path(pin.get("source"), label="toolchain source")
    if source != TOOLCHAIN_SOURCE:
        raise GuardFailed("the reused #40 toolchain names another source")
    path = REPO_ROOT / source
    try:
        actual_hash = hosted.sha256_file(path)
    except OSError as exc:
        raise GuardFailed(f"cannot read the reused #40 toolchain source: {exc}") from exc
    if actual_hash != pin["source_sha256"]:
        raise GuardFailed("the reused #40 toolchain source changed after review")
    spec = importlib.util.spec_from_file_location("d1_toolchain_preflight", path)
    if spec is None or spec.loader is None:
        raise GuardFailed("the reused #40 toolchain module cannot be loaded")
    module = importlib.util.module_from_spec(spec)
    sys.modules["d1_toolchain_preflight"] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - import failures must fail closed
        raise GuardFailed(f"the reused #40 toolchain module failed to load: {exc}") from exc
    expected = {
        "RUST_VERSION": pin["rust_version"],
        "HOST_TRIPLE": pin["host_triple"],
        "RUSTC_COMMIT": pin["rustc_commit"],
        "CARGO_COMMIT": pin["cargo_commit"],
        "RUST_CHANNEL_SHA256": pin["channel_sha256"],
        "RUST_ARCHIVE_SHA256": pin["archive_sha256"],
    }
    for name, value in expected.items():
        if getattr(module, name, None) != value:
            raise GuardFailed(f"the reused #40 toolchain pin {name} changed")
    if tuple(module.REQUIRED_COMPONENTS) != tuple(pin["components"]):
        raise GuardFailed("the reused #40 toolchain component set changed")
    return module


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


def require_disk_startup_probe(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> None:
    """Reuse every existing gate, then require the explicit probe opt-in."""
    require_disk_trial(environ=environ, platform=platform, euid=euid)
    env = dict(os.environ if environ is None else environ)
    if env.get(PROBE_ENV) != "1":
        raise IsolationUnavailable(
            "the diagnostic startup probe is only an explicit hosted macOS trial from main"
        )


def _read_all(descriptor: int, *, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    while True:
        chunk = os.read(descriptor, min(1024 * 1024, max_bytes + 1 - total))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise GuardFailed("a trial file exceeded its bound")
        chunks.append(chunk)
    return b"".join(chunks)


def _write_all(descriptor: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise GuardFailed("a sealed artifact write made no progress")
        view = view[written:]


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
        data = _read_all(descriptor, max_bytes=max_bytes)
    finally:
        os.close(descriptor)
    return data


def _read_sealed(path: Path, *, expected_sha256: str, expected_size: int) -> None:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) != 0o500
            or info.st_nlink != 1
            or info.st_size != expected_size
        ):
            raise GuardFailed("the sealed workload is not a fixed owner-private 0500 file")
        digest = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > expected_size:
                raise GuardFailed("the sealed workload grew during verification")
            digest.update(chunk)
    finally:
        os.close(descriptor)
    if total != expected_size or digest.hexdigest() != expected_sha256:
        raise GuardFailed("the sealed workload does not match its recorded identity")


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


def _read_regular(path: Path, *, label: str, max_bytes: int) -> bytes:
    descriptor = os.open(
        path,
        os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    try:
        info = os.fstat(descriptor)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.geteuid()
            or not stat.S_IMODE(info.st_mode) & 0o111
        ):
            raise GuardFailed(f"{label} is not an owner-executable file")
        if info.st_size <= 0 or info.st_size > max_bytes:
            raise GuardFailed(f"{label} has an unexpected size")
        data = _read_all(descriptor, max_bytes=max_bytes)
    finally:
        os.close(descriptor)
    if len(data) != info.st_size:
        raise GuardFailed(f"{label} changed while it was read")
    return data


def _sync_dir(path: Path) -> None:
    descriptor = os.open(
        path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def install_verified_toolchain(work: Path, module, manifest: dict) -> dict:
    """Install the #40 pinned toolchain from its verified archive, then check it."""
    if platform_module.system() != "Darwin" or platform_module.machine() != "arm64":
        raise IsolationUnavailable(
            "the reused #40 verified installation is macOS arm64 only"
        )
    pin = manifest["toolchain"]
    install_root = work / "install"
    install_root.mkdir(mode=0o700)
    dist = module.prepare_temp_layout(install_root)
    downloads = install_root / "downloads"
    channel = downloads / "channel-rust.toml"
    channel_info = module.download_pinned_file(
        url=module.RUST_CHANNEL_URL,
        expected_sha256=module.RUST_CHANNEL_SHA256,
        destination=channel,
        max_bytes=module.MAX_CHANNEL_BYTES,
        mode=0o444,
        label="Rust channel manifest",
    )
    channel_metadata = module.verify_channel_metadata(
        module.read_bounded(channel, max_bytes=module.MAX_CHANNEL_BYTES)
    )
    if channel_metadata.get("version") != pin["rust_version"]:
        raise GuardFailed("the verified channel names another Rust version")
    archive = downloads / f"rust-{module.RUST_VERSION}-{module.HOST_TRIPLE}.tar.xz"
    archive_info = module.download_pinned_file(
        url=module.RUST_ARCHIVE_URL,
        expected_sha256=module.RUST_ARCHIVE_SHA256,
        destination=archive,
        max_bytes=module.MAX_ARCHIVE_BYTES,
        mode=0o444,
        label="Rust distribution archive",
    )
    metadata = module.archive_metadata(archive)
    module.extract_selected(archive, destination=dist, metadata=metadata)
    source_dir = dist / metadata["top"]
    installer = source_dir / "install.sh"
    if not installer.is_file():
        raise GuardFailed("the verified Rust installer is missing")
    toolchain = work / "toolchain"
    install_env = module.clean_environment(install_root)
    module.run_checked(
        [
            "/bin/bash",
            installer,
            f"--prefix={toolchain}",
            f"--components={','.join(module.REQUIRED_COMPONENTS)}",
            "--disable-ldconfig",
        ],
        cwd=source_dir,
        env=install_env,
        timeout=900,
        label="official Rust installer",
        max_output=module.MAX_INSTALL_OUTPUT,
    )
    installed = module.verify_installed_tree(
        toolchain,
        expected_files=metadata["expected_files"],
        required_components=module.REQUIRED_COMPONENTS,
    )
    if installed["tree_sha256"] != metadata["expected_tree_sha256"]:
        raise GuardFailed("the installed Rust tree does not match the verified archive")

    probe_env = module.clean_environment(install_root)
    probe_env["PATH"] = f"{toolchain / 'bin'}:{module.TRUSTED_PATH}"
    rustc_result = module.run_checked(
        [toolchain / "bin" / "rustc", "-vV"],
        cwd=install_root,
        env=probe_env,
        timeout=60,
        label="rustc identity probe",
        max_output=module.MAX_EXAMPLE_OUTPUT,
    )
    cargo_result = module.run_checked(
        [toolchain / "bin" / "cargo", "-V"],
        cwd=install_root,
        env=probe_env,
        timeout=60,
        label="cargo identity probe",
        max_output=module.MAX_EXAMPLE_OUTPUT,
    )
    rustc_values = {}
    for line in rustc_result.stdout.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            rustc_values[key.strip()] = value.strip()
    if rustc_values.get("release") != pin["rust_version"]:
        raise GuardFailed("the installed rustc release is not the reviewed version")
    if rustc_values.get("commit-hash") != pin["rustc_commit"]:
        raise GuardFailed("the installed rustc commit is not the reviewed commit")
    if rustc_values.get("host") != pin["host_triple"]:
        raise GuardFailed("the installed rustc host is not the reviewed host")
    cargo_text = cargo_result.stdout.strip()
    if not cargo_text.startswith(f"cargo {pin['rust_version']} "):
        raise GuardFailed("the installed cargo release is not the reviewed version")
    if pin["cargo_commit"][:9] not in cargo_text:
        raise GuardFailed("the installed cargo commit is not the reviewed commit")

    return {
        "toolchain": toolchain,
        "evidence": {
            "source_sha256": pin["source_sha256"],
            "channel_sha256": channel_info["sha256"],
            "archive_sha256": archive_info["sha256"],
            "tree_sha256": installed["tree_sha256"],
            "rustc_sha256": installed["binary_sha256"]["rustc"],
            "cargo_sha256": installed["binary_sha256"]["cargo"],
            "rustc_release": rustc_values.get("release"),
            "rustc_commit": rustc_values.get("commit-hash"),
            "rustc_host": rustc_values.get("host"),
            "cargo": cargo_text,
        },
    }


def select_compiled_workload(
    stdout: str, *, target_dir: Path, manifest: dict, repo_root: Path = REPO_ROOT
) -> tuple[Path, dict]:
    """Select the one fixed feature-gated lib-test artifact from sealed Cargo JSON."""
    workload = manifest["workload"]
    rows = hosted.parse_compiler_artifacts(stdout)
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
    features = row.get("features")
    if not isinstance(features, list) or workload["feature"] not in features:
        raise GuardFailed("the compiler artifact was not built with the private disk feature")
    executable = row.get("executable")
    if not isinstance(executable, str) or not executable:
        raise GuardFailed("the compiler artifact has no executable")
    path = hosted.lexical_under(executable, target_dir)
    name_match = EXECUTABLE_NAME.fullmatch(path.name)
    if name_match is None:
        raise GuardFailed("the compiler artifact is not the expected workload executable name")
    parent = path.parent
    metadata_dir = parent.parent
    in_layout = (
        parent.name == "out"
        and BUILD_DIR_NAME.fullmatch(metadata_dir.name) is not None
        and metadata_dir.parent.name == BUILD_CRATE_NAME
        and metadata_dir.parent.parent == target_dir / "debug" / "build"
        and name_match.group(1) == metadata_dir.name
    )
    if not in_layout:
        raise GuardFailed("the compiler artifact is not under the fixed cargo output layout")
    info = _require_regular_owned(
        path, label="the fixed workload executable", max_bytes=MAX_EXECUTABLE_BYTES
    )
    if not stat.S_IMODE(info.st_mode) & 0o111:
        raise GuardFailed("the fixed workload executable is not executable")
    if Path(os.path.realpath(path)) != path:
        raise GuardFailed("the fixed workload executable resolves elsewhere")
    isolation.reject_redirected_components(target_dir, path)
    return path, {"features": features, "artifact_bytes": info.st_size}


def build_workload(
    work: Path, module, toolchain: Path, manifest: dict
) -> tuple[Path, dict]:
    """Build the fixed feature-gated lib-test target into a new uncached target."""
    build_root = work / "build"
    build_root.mkdir(mode=0o700)
    cargo_home = build_root / "cargo-home"
    target = build_root / "target"
    for directory in (cargo_home, target):
        directory.mkdir(mode=0o700)
        if any(directory.iterdir()):
            raise GuardFailed("the new cargo directory was not empty")
    env = module.clean_environment(work / "install")
    env["PATH"] = f"{toolchain / 'bin'}:{env['PATH']}"
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target)
    env["RUSTC"] = str(toolchain / "bin" / "rustc")
    env["CARGO_TERM_COLOR"] = "never"
    result = module.run_checked(
        [
            toolchain / "bin" / "cargo",
            "test",
            "--locked",
            "-p",
            "alloto-core",
            "--lib",
            "--features",
            manifest["workload"]["feature"],
            "--no-run",
            "--message-format=json",
        ],
        cwd=REPO_ROOT,
        env=env,
        timeout=BUILD_TIMEOUT_SECONDS,
        label="fixed workload build",
        max_output=MAX_BUILD_OUTPUT,
    )
    artifact, evidence = select_compiled_workload(
        result.stdout, target_dir=target, manifest=manifest
    )
    return artifact, {
        **evidence,
        "target_was_empty": True,
        "cargo_home_was_empty": True,
    }


def seal_workload(source: Path, base: Path, manifest: dict) -> dict:
    """Copy the exact same-run artifact into the scratch and freeze its identity."""
    sealed = base / manifest["workload"]["sealed"]
    sealed.parent.mkdir(mode=0o700, exist_ok=True)
    parent_info = sealed.parent.lstat()
    if (
        stat.S_ISLNK(parent_info.st_mode)
        or not stat.S_ISDIR(parent_info.st_mode)
        or parent_info.st_uid != os.geteuid()
        or stat.S_IMODE(parent_info.st_mode) != 0o700
        or any(sealed.parent.iterdir())
    ):
        raise GuardFailed("the sealed directory is not empty and owner-private")
    data = _read_regular(
        source, label="the built workload artifact", max_bytes=MAX_EXECUTABLE_BYTES
    )
    digest = _sha256_bytes(data)
    descriptor = os.open(
        sealed,
        os.O_CREAT
        | os.O_EXCL
        | os.O_WRONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0),
        0o600,
    )
    try:
        _write_all(descriptor, data)
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(sealed, 0o500)
    _sync_dir(sealed.parent)
    _read_sealed(sealed, expected_sha256=digest, expected_size=len(data))
    return {
        "sha256": digest,
        "bytes": len(data),
        "artifact_sha256": _sha256_bytes(data),
    }


def require_live_loopback(listener: socket.socket, port: int) -> None:
    """Prove the fixed denial target accepts a harness connection."""
    if not 0 < port < 65536:
        raise GuardFailed("the loopback control port is invalid")
    listener.settimeout(ACCEPT_TIMEOUT_SECONDS)
    try:
        with socket.create_connection(
            ("127.0.0.1", port), timeout=ACCEPT_TIMEOUT_SECONDS
        ):
            connection, _ = listener.accept()
            connection.close()
    except OSError as exc:
        raise GuardFailed("the live synthetic loopback target is not reachable") from exc


def build_disk_profile(
    *,
    scratch: Path,
    config_library: Path,
    backup_root: Path,
    synthetic_host_home: Path,
    read_control: Path,
    home_read_deny_dirs: list[Path],
    allow_writes: bool = True,
) -> str:
    """A separately scoped read allowlist, not the permissive #50 profile.

    The diagnostic probe uses `allow_writes=False`: the same read policy, with
    every file write and all network denied and no write exception at all.
    """
    if (
        scratch.name != FIXED_SCRATCH_NAME
        or scratch.parent.parent != isolation.DEFAULT_PARENT
        or not scratch.parent.name.startswith("alloto-d-claude-")
        or read_control != scratch.parent / FIXED_READ_CONTROL
        or any(
            read_control.is_relative_to(path)
            for path in (synthetic_host_home, *home_read_deny_dirs)
        )
    ):
        raise GuardFailed("the live read control is not outside the scratch read allowlist")

    def quoted(path: Path) -> str:
        return str(path).replace("\\", "\\\\").replace('"', '\\"')

    lines = [
        "(version 1)",
        "(allow default)",
        "(deny file-read*)",
        "(allow file-read*",
        f'  (subpath "{quoted(scratch)}")',
        # Fixed Mach-O loader and linked install names; no cache or framework tree.
        '  (literal "/usr/lib/dyld")',
        '  (literal "/usr/lib/libSystem.B.dylib")',
        '  (literal "/usr/lib/libiconv.2.dylib")',
        ")",
        "(allow file-read-metadata",
        '  (literal "/")',
        '  (literal "/private")',
        '  (literal "/private/var")',
        '  (literal "/private/var/tmp")',
        f'  (literal "{quoted(scratch.parent)}")',
        ")",
        "(deny file-read*",
        f'  (subpath "{quoted(synthetic_host_home)}")',
    ]
    for path in home_read_deny_dirs:
        lines.append(f'  (subpath "{quoted(path)}")')
    lines += [
        ")",
        "(deny file-write*)",
    ]
    if allow_writes:
        lines += [
            "(allow file-write*",
            f'  (subpath "{quoted(config_library)}")',
            f'  (subpath "{quoted(backup_root)}")',
            ")",
        ]
    lines += [
        # The compiled write process has no network allowance at all. The
        # workload still attempts the live harness loopback target and the
        # fixed external control, and must observe an explicit sandbox denial.
        "(deny network*)",
    ]
    return "\n".join(lines) + "\n"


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
    if report.get("receipts") != 3:
        raise GuardFailed("the workload did not persist exactly three receipts")
    if report.get("config_bytes") != len(SEED):
        raise GuardFailed("the restored profile length is not the fixed fixture length")
    return report


def _workload_phase(stdout: bytes) -> str:
    if len(stdout) > MAX_MARKER_BYTES:
        return "output-too-large"
    # Accept only an ordered prefix of whole, newline-terminated phase records.
    observed = tuple(
        line[len(PROGRESS_MARKER):]
        for line in stdout.split(b"\n")[:-1]
        if line.startswith(PROGRESS_MARKER)
    )
    if not observed:
        return "not-observed"
    if observed != PROGRESS_PHASES[:len(observed)]:
        return "invalid-sequence"
    return PROGRESS_PHASES[len(observed) - 1].decode("ascii")


def _probe_snapshot(paths: list[Path]) -> list[tuple]:
    """Snapshot the full probe tree and fail on any traversal error."""
    return hosted.snapshot(paths, fail_closed=True)


def _probe_setup_failure(phase: str) -> str:
    """A fixed, sanitized setup diagnostic; never include nested exception text."""
    if phase not in PROBE_SETUP_PHASES:
        phase = "unknown"
    return (
        f"the fixed D startup probe failed: "
        f"termination={PROBE_SETUP_TERMINATION}; phase={phase}"
    )


def _run_confined_workload(
    command: list[str],
    *,
    env: dict[str, str],
    cwd: str,
    check_protected: Callable[[], None],
    check_state: Callable[[], dict],
) -> tuple[dict, dict]:
    stdout = b""
    report = None
    output = "not-checked"
    try:
        completed = subprocess.run(
            command, capture_output=True, env=env, cwd=cwd,
            timeout=TRIAL_TIMEOUT_SECONDS, check=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or b""
        termination = "timeout"
    except (OSError, subprocess.SubprocessError):
        termination = "launch-error"
    else:
        stdout = completed.stdout
        code = completed.returncode
        termination = f"signal:{-code}" if code < 0 else f"exit:{code}"
        if code == 0:
            try:
                if completed.stderr.decode("utf-8").strip():
                    output = "stderr"
                else:
                    report = parse_workload_output(stdout.decode("utf-8"))
                    output = "valid"
            except (UnicodeError, GuardFailed):
                output = "invalid"

    snapshot, postcondition = "not-verified", "not-checked"
    try:
        check_protected()
        snapshot, postcondition = "unchanged", "not-verified"
        state = check_state()
        postcondition = "verified"
    except (GuardFailed, OSError, ValueError, RecursionError):
        pass  # Failure diagnostics never include child output or verifier details.
    if report is None or postcondition != "verified":
        raise GuardFailed(
            f"the fixed D disk workload failed: termination={termination}; "
            f"phase={_workload_phase(stdout)}; output={output}; "
            f"snapshot={snapshot}; postcondition={postcondition}"
        )
    return report, state


def build_probe_command(profile: Path, sealed_path: Path) -> list[str]:
    """The fixed libtest --list selection; no test-body execution flag."""
    return [
        str(isolation.SANDBOX_EXEC),
        "-f",
        str(profile),
        str(sealed_path),
        *PROBE_LIST_ARGS,
    ]


def build_probe_environment(paths: dict) -> dict:
    """A stricter child environment: no disk-trial opt-in or loopback port."""
    return {
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "LANG": "en_US.UTF-8",
        "LC_ALL": "en_US.UTF-8",
        "HOME": str(paths["home"]),
        "CLAUDE_CONFIG_DIR": str(paths["config_library"]),
        "CLAUDE_DESKTOP_CONFIG_DIR": str(paths["home"] / ".config" / "Claude-3p"),
        "TMPDIR": str(paths["home"] / "tmp"),
    }


def _probe_listed_exact_test(
    stdout: bytes, *, stderr_present: bool, termination: str
) -> bool:
    """Accept only the exact bounded libtest listing with no stderr or logs."""
    if termination != "exit:0" or stderr_present:
        return False
    if len(stdout) > MAX_PROBE_OUTPUT_BYTES:
        return False
    try:
        text = stdout.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return text == PROBE_EXPECTED_LISTING


def _format_probe_diagnostic(observation: dict) -> str:
    """Only fixed redacted fields; never child output, paths or libc values."""
    return (
        f"termination={observation['termination']}; "
        f"test_listed={observation['test_listed']}; "
        f"snapshot_match={observation['snapshot_match']}; "
        f"postcondition={observation['postcondition']}"
    )


def _stop_probe_process(process: subprocess.Popen) -> None:
    """Stop the group, reap the leader and close the pipes; refuse on error."""
    failed = False
    try:
        process.poll()  # On macOS, a zombie-only process group can report EPERM.
    except OSError:
        failed = True
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass  # The group is already gone.
    except OSError:
        failed = True
        try:
            process.kill()
        except OSError:
            pass  # Still attempt to reap and report the cleanup failure.
    try:
        process.wait(timeout=PROBE_STOP_TIMEOUT_SECONDS)
    except (subprocess.SubprocessError, OSError):
        failed = True
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is None or stream.closed:
            continue
        try:
            stream.close()
        except OSError:
            failed = True
    if failed:
        raise GuardFailed("the probe process cleanup failed")


def _collect_probe_output(
    process: subprocess.Popen, *, deadline: float
) -> tuple[bytes, bool, str]:
    """Drain both pipes with a hard byte cap and no unbounded buffering."""
    selector = selectors.DefaultSelector()
    stdout = bytearray()
    stderr_present = False
    stderr_bytes = 0
    try:
        for stream in (process.stdout, process.stderr):
            if stream is None:
                raise GuardFailed("a probe pipe is missing")
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return bytes(stdout), stderr_present, "timeout"
            for key, _ in selector.select(min(remaining, PROBE_POLL_SECONDS)):
                stream = key.fileobj
                chunk = os.read(stream.fileno(), PROBE_PIPE_READ_BYTES)
                if not chunk:
                    selector.unregister(stream)
                    continue
                if stream is process.stdout:
                    if len(stdout) + len(chunk) > MAX_PROBE_OUTPUT_BYTES:
                        return bytes(stdout), stderr_present, "overflow"
                    stdout.extend(chunk)
                else:
                    stderr_present = True
                    stderr_bytes += len(chunk)
                    if stderr_bytes > MAX_PROBE_OUTPUT_BYTES:
                        return bytes(stdout), stderr_present, "overflow"
        return bytes(stdout), stderr_present, "eof"
    finally:
        selector.close()


def _run_confined_probe(
    command: list[str],
    *,
    env: dict[str, str],
    cwd: str,
    work_dir: Path,
    check_snapshot: Callable[[], None],
    check_postcondition: Callable[[], None],
) -> dict:
    """Run the fixed list command with capped pipes and redacted reporting."""
    termination = "launch-error"
    test_listed = "no"
    stdout = b""
    stderr_present = False
    outcome = "launch-error"
    process = None
    deadline = time.monotonic() + TRIAL_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            cwd=cwd,
            start_new_session=True,
            close_fds=True,
        )
        termination = "pipe-error"
        if process.stdin is None:
            raise GuardFailed("the probe stdin pipe is missing")
        process.stdin.close()
        stdout, stderr_present, outcome = _collect_probe_output(
            process, deadline=deadline
        )
        if outcome != "eof":
            termination = outcome
        else:
            termination = "reap-error"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                termination = "timeout"
            else:
                try:
                    code = process.wait(timeout=remaining)
                except subprocess.TimeoutExpired:
                    termination = "timeout"
                else:
                    termination = f"signal:{-code}" if code < 0 else f"exit:{code}"
    except Exception:  # noqa: BLE001 - keep the fixed failure code for this operation
        pass
    finally:
        if process is not None:
            try:
                _stop_probe_process(process)
            except Exception:  # noqa: BLE001 - cleanup errors must never become a pass
                termination = "cleanup-error"
    if outcome == "eof" and _probe_listed_exact_test(
        stdout, stderr_present=stderr_present, termination=termination
    ):
        test_listed = "yes"

    snapshot_match, postcondition = "no", "not-checked"
    try:
        check_snapshot()
        snapshot_match, postcondition = "yes", "not-verified"
        check_postcondition()
        postcondition = "verified"
    except Exception:  # noqa: BLE001 - report only the fixed verifier status
        pass  # Failure diagnostics never include child output or verifier details.
    return {
        "termination": termination,
        "test_listed": test_listed,
        "snapshot_match": snapshot_match,
        "postcondition": postcondition,
    }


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
    if len(receipts) != 3:
        raise GuardFailed("the backup root does not contain exactly three receipts")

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
    if ids != {1, 3, 6}:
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
    if state.get("last") != 7:
        raise GuardFailed("the final undo commit id is not the fixed value")

    sequence_raw = _read_private(paths["sequence"], max_bytes=MAX_TRIAL_FILE_BYTES)
    try:
        sequence = int(sequence_raw.decode("ascii").strip())
    except (UnicodeDecodeError, ValueError) as exc:
        raise GuardFailed(f"the transaction sequence is not an id: {exc}") from exc
    if sequence != 7 or state.get("last") != sequence:
        raise GuardFailed("the transaction sequence is not the fixed value")

    read_control = verify_live_read_control(paths)

    return {
        "receipts": {"count": 3, "ids": sorted(ids), "field_only": True, "mode": "0600"},
        "config": {
            "sha256": _sha256_bytes(final),
            "bytes": len(final),
            "mode": "0600",
        },
        "read_control": {"sha256": _sha256_bytes(read_control), "unchanged": True},
    }


def verify_live_read_control(paths: dict) -> bytes:
    """Unsandboxed, verify that the exact control path can actually be read."""
    path = paths["read_control"]
    isolation.reject_redirected_components(paths["base"], path)
    data = _read_private(path, max_bytes=MAX_TRIAL_FILE_BYTES)
    if data != READ_CONTROL_BYTES:
        raise GuardFailed("the live read control does not contain the fixed synthetic bytes")
    return data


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
    scratch = isolation._private_dir(base / FIXED_SCRATCH_NAME)
    home = isolation._private_dir(scratch / "home")
    host = isolation._private_dir(scratch / manifest["protected"]["synthetic_host_home"])
    config_library = isolation._private_dir(home / manifest["allowed"]["config_library"])
    backup_root = isolation._private_dir(home / manifest["allowed"]["backup_root"])
    other_scratch = isolation._private_dir(scratch / "other-scratch")
    read_control_dir = isolation._private_dir(base / FIXED_READ_CONTROL.parent)
    run_dir = isolation._private_dir(base / "run")
    sealed_dir = isolation._private_dir(scratch / FIXED_SEALED_PATH.parent)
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
    read_control = base / FIXED_READ_CONTROL
    isolation._write_private(read_control, READ_CONTROL_BYTES)
    config_file = config_library / manifest["allowed"]["config_file"]
    state_file = backup_root / "state.json"
    sequence = backup_root / "sequence"
    for path in (
        scratch,
        home,
        host,
        config_library,
        backup_root,
        other_scratch,
        read_control,
        run_dir,
        home / "tmp",
        config_file,
        state_file,
        sequence,
    ):
        isolation.reject_redirected_components(base, path)
    if any(config_library.iterdir()) or any(backup_root.iterdir()):
        raise GuardFailed("a synthetic writable root was not empty")
    if any(sealed_dir.iterdir()):
        raise GuardFailed("the sealed directory was not empty")
    return {
        "base": base,
        "scratch": scratch,
        "home": home,
        "host": host,
        "config_library": config_library,
        "backup_root": backup_root,
        "other_scratch": other_scratch,
        "read_control": read_control,
        "read_control_dir": read_control_dir,
        "run_dir": run_dir,
        "sealed_dir": sealed_dir,
        "config_file": config_file,
        "state_file": state_file,
        "sequence": sequence,
    }


def _require_passed_boundary(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> dict:
    """Run and validate the established boundary proof without changing it."""
    boundary_proof = isolation.prove_boundary(
        environ=environ, platform=platform, euid=euid
    )
    if boundary_proof.get("status") != "passed":
        raise GuardFailed("the established D synthetic boundary proof did not pass")
    if boundary_proof.get("candidate_execution") is not False:
        raise GuardFailed("the boundary proof unexpectedly authorised candidate execution")
    if boundary_proof.get("write_suite") is not False:
        raise GuardFailed("the boundary proof unexpectedly enabled the write suite")
    return boundary_proof


def _stage_sealed_workload(
    work: Path,
    module,
    manifest: dict,
    *,
    on_phase: Callable[[str], None] | None = None,
) -> tuple[dict, dict, dict, dict, Path]:
    """Reuse the reviewed install, build, stage, seal and reread sequence."""
    if on_phase is not None:
        on_phase("toolchain")
    try:
        installed = install_verified_toolchain(work, module, manifest)
        if on_phase is not None:
            on_phase("build")
        artifact, build_evidence = build_workload(
            work, module, installed["toolchain"], manifest
        )
    except module.PreflightError as exc:
        raise GuardFailed(f"the verified pinned toolchain path failed: {exc}") from exc

    if on_phase is not None:
        on_phase("stage")
    paths = _prepare_tree(manifest)
    if on_phase is not None:
        on_phase("seal")
    try:
        sealed = seal_workload(artifact, paths["scratch"], manifest)
        sealed_path = paths["scratch"] / manifest["workload"]["sealed"]
        _read_sealed(
            sealed_path,
            expected_sha256=sealed["sha256"],
            expected_size=sealed["bytes"],
        )
    except BaseException:
        shutil.rmtree(paths["base"], ignore_errors=True)
        raise
    return installed, build_evidence, paths, sealed, sealed_path


def prove_disk_round_trip(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> dict:
    require_disk_trial(environ=environ, platform=platform, euid=euid)
    manifest = load_manifest()

    # 1. The established positive/negative boundary proof, unchanged, in this
    #    same run and before the disk workload. Nothing below runs if it fails.
    boundary_proof = _require_passed_boundary(
        environ=environ, platform=platform, euid=euid
    )

    module = load_toolchain(manifest)
    manifest_sha256 = hosted.sha256_file(MANIFEST_PATH)
    old_umask = os.umask(0o077)
    work = None
    paths = None
    listener = None
    try:
        work = Path(
            tempfile.mkdtemp(prefix="alloto-d-claude-work-", dir=isolation.DEFAULT_PARENT)
        )
        isolation._validate_private_parent(work)
        installed, build_evidence, paths, sealed, sealed_path = (
            _stage_sealed_workload(work, module, manifest)
        )

        listener, port = isolation._loopback_listener()
        # #50's own positive loopback controls already ran above. Independently
        # prove this run's denial target is live before the confined workload
        # launches, so an explicit EACCES/EPERM from the workload can only be
        # the sandbox denying a reachable target, never a refused dead port.
        require_live_loopback(listener, port)
        profile = paths["run_dir"] / "enforcing.sb"
        profile.write_text(
            build_disk_profile(
                scratch=paths["scratch"],
                config_library=paths["config_library"],
                backup_root=paths["backup_root"],
                synthetic_host_home=paths["host"],
                read_control=paths["read_control"],
                home_read_deny_dirs=[
                    paths["home"] / relative
                    for relative in manifest["protected"]["home_read_deny_dirs"]
                ],
            ),
            encoding="utf-8",
        )
        isolation.reject_redirected_components(paths["base"], profile)

        protected_paths = [
            paths["host"],
            paths["home"],
            paths["other_scratch"],
            paths["read_control_dir"],
            paths["sealed_dir"],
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
            "ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT": str(port),
        }
        command = [
            str(isolation.SANDBOX_EXEC),
            "-f",
            str(profile),
            str(sealed_path),
            "--exact",
            TEST_NAME,
            "--test-threads=1",
            "--nocapture",
        ]
        verify_live_read_control(paths)
        # Re-verify the exact sealed identity immediately before launch.
        _read_sealed(
            sealed_path,
            expected_sha256=sealed["sha256"],
            expected_size=sealed["bytes"],
        )

        def check_protected() -> None:
            if hosted.verify_snapshot(
                before, isolation.snapshot_excluding(protected_paths, writable_subtrees)
            ):
                raise GuardFailed("the protected synthetic tree changed")

        def check_state() -> dict:
            state = verify_trial_state(paths, manifest)
            _read_sealed(
                sealed_path,
                expected_sha256=sealed["sha256"],
                expected_size=sealed["bytes"],
            )
            return state

        report, state = _run_confined_workload(
            command, env=env, cwd=str(paths["scratch"]),
            check_protected=check_protected, check_state=check_state,
        )

        return {
            "schema": 1,
            "kind": KIND,
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": manifest_sha256,
            "toolchain": installed["evidence"],
            "workload": {
                "source_sha256": manifest["workload"]["source_sha256"],
                "test_name": TEST_NAME,
                "build": build_evidence,
                "sealed": {"sha256": sealed["sha256"], "bytes": sealed["bytes"], "mode": "0500"},
            },
            "isolation_proof": {
                "status": boundary_proof["status"],
                "manifest_sha256": boundary_proof["manifest_sha256"],
                "fixture_sha256": boundary_proof["fixture_sha256"],
                "checks": boundary_proof["checks"],
            },
            "confinement": {
                "read_control": report["boundary"]["read_control"],
                "scratch_read": report["boundary"]["scratch_read"],
                "observed_before_write": report["checks"][
                    "confinement_observed_before_write"
                ],
            },
            "boundary": report["boundary"],
            "checks": report["checks"],
            "receipts": state["receipts"],
            "config": state["config"],
            "read_control": state["read_control"],
            "postcheck": {"unchanged": True},
        }
    finally:
        if listener is not None:
            listener.close()
        if paths is not None:
            shutil.rmtree(paths["base"], ignore_errors=True)
        if work is not None:
            shutil.rmtree(work, ignore_errors=True)
        os.umask(old_umask)


def verify_probe_postcondition(paths: dict, sealed: dict, sealed_path: Path) -> None:
    """Independent proof that the probe wrote no fixture and changed no seal."""
    _read_sealed(
        sealed_path,
        expected_sha256=sealed["sha256"],
        expected_size=sealed["bytes"],
    )
    verify_live_read_control(paths)
    if any(paths["config_library"].iterdir()) or any(paths["backup_root"].iterdir()):
        raise GuardFailed("the diagnostic startup probe wrote a fixture root")
    for path in (paths["config_file"], paths["state_file"], paths["sequence"]):
        if path.exists() or path.is_symlink():
            raise GuardFailed("the diagnostic startup probe created a fixture file")


def probe_startup(
    *,
    environ: dict[str, str] | None = None,
    platform: str | None = None,
    euid: int | None = None,
) -> dict:
    """Diagnostic-only: list the fixed test in the sealed read-only sandbox."""
    phase = "guard"
    old_umask = None
    work = None
    paths = None
    try:
        require_disk_startup_probe(environ=environ, platform=platform, euid=euid)

        phase = "manifest"
        manifest = load_manifest()

        # The same established boundary proof gates the probe before any build.
        phase = "boundary"
        boundary_proof = _require_passed_boundary(
            environ=environ, platform=platform, euid=euid
        )

        phase = "toolchain"
        module = load_toolchain(manifest)
        phase = "manifest"
        manifest_sha256 = hosted.sha256_file(MANIFEST_PATH)

        phase = "stage"
        old_umask = os.umask(0o077)
        work = Path(
            tempfile.mkdtemp(prefix="alloto-d-claude-work-", dir=isolation.DEFAULT_PARENT)
        )
        isolation._validate_private_parent(work)

        def set_phase(value: str) -> None:
            nonlocal phase
            phase = value

        installed, build_evidence, paths, sealed, sealed_path = (
            _stage_sealed_workload(work, module, manifest, on_phase=set_phase)
        )

        phase = "profile"
        profile = paths["run_dir"] / PROBE_PROFILE_NAME
        profile.write_text(
            build_disk_profile(
                scratch=paths["scratch"],
                config_library=paths["config_library"],
                backup_root=paths["backup_root"],
                synthetic_host_home=paths["host"],
                read_control=paths["read_control"],
                home_read_deny_dirs=[
                    paths["home"] / relative
                    for relative in manifest["protected"]["home_read_deny_dirs"]
                ],
                allow_writes=False,
            ),
            encoding="utf-8",
        )
        isolation.reject_redirected_components(paths["base"], profile)

        phase = "read-control"
        verify_live_read_control(paths)
        phase = "seal"
        _read_sealed(
            sealed_path,
            expected_sha256=sealed["sha256"],
            expected_size=sealed["bytes"],
        )
        # Full tree snapshot: the probe is allowed no write anywhere, and a
        # traversal error must fail closed instead of being silently skipped.
        phase = "snapshot"
        before = _probe_snapshot([paths["base"]])

        def check_snapshot() -> None:
            if hosted.verify_snapshot(before, _probe_snapshot([paths["base"]])):
                raise GuardFailed("the full D startup probe tree changed")

        def check_postcondition() -> None:
            verify_probe_postcondition(paths, sealed, sealed_path)

        phase = "launch"
        observation = _run_confined_probe(
            build_probe_command(profile, sealed_path),
            env=build_probe_environment(paths),
            cwd=str(paths["scratch"]),
            work_dir=work,
            check_snapshot=check_snapshot,
            check_postcondition=check_postcondition,
        )
        termination = observation["termination"]
        if termination != "exit:0" or observation["test_listed"] != "yes":
            refusal_phase = {
                "launch-error": "launch",
                "pipe-error": "output",
                "overflow": "output",
                "timeout": "run",
                "reap-error": "reap",
                "cleanup-error": "cleanup",
            }.get(termination, "listing")
        elif observation["snapshot_match"] != "yes":
            refusal_phase = "snapshot"
        elif observation["postcondition"] != "verified":
            refusal_phase = "postcondition"
        else:
            phase = "report"
            return {
                "schema": 1,
                "kind": KIND,
                "mode": PROBE_MODE,
                "status": "passed",
                "diagnostic_only": True,
                "candidate_execution": False,
                "write_suite": False,
                "manifest_sha256": manifest_sha256,
                "toolchain": installed["evidence"],
                "workload": {
                    "source_sha256": manifest["workload"]["source_sha256"],
                    "test_name": TEST_NAME,
                    "build": build_evidence,
                    "sealed": {"sha256": sealed["sha256"], "bytes": sealed["bytes"], "mode": "0500"},
                },
                "isolation_proof": {
                    "status": boundary_proof["status"],
                    "manifest_sha256": boundary_proof["manifest_sha256"],
                    "fixture_sha256": boundary_proof["fixture_sha256"],
                    "checks": boundary_proof["checks"],
                },
                "command_args": list(PROBE_LIST_ARGS),
                "termination": observation["termination"],
                "test_listed": observation["test_listed"],
                "snapshot_match": observation["snapshot_match"],
                "postcondition": observation["postcondition"],
                "test_body_executed": False,
                "fixture_writes": False,
                "postcheck": {"unchanged": True},
            }
        refusal = _format_probe_diagnostic(observation)
    except IsolationUnavailable:
        raise IsolationUnavailable(_probe_setup_failure(phase)) from None
    except Exception:  # noqa: BLE001 - nested probe failure details stay private
        raise GuardFailed(_probe_setup_failure(phase)) from None
    finally:
        try:
            if old_umask is not None:
                os.umask(old_umask)
            if paths is not None:
                shutil.rmtree(paths["base"], ignore_errors=True)
            if work is not None:
                shutil.rmtree(work, ignore_errors=True)
        except Exception:  # noqa: BLE001 - do not leak cleanup details either
            raise GuardFailed(_probe_setup_failure("cleanup")) from None

    raise GuardFailed(f"the fixed D startup probe failed: phase={refusal_phase}; {refusal}")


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
        help="verify the fixed workload, fixture, toolchain and isolation pins without executing anything",
    )
    modes.add_argument(
        "--prove-disk-round-trip",
        action="store_true",
        help="run the input-free hosted macOS trial; refuses everywhere else",
    )
    modes.add_argument(
        "--probe-startup",
        action="store_true",
        help=(
            "diagnostic only: list the fixed test in the sealed read-only "
            "sandbox, never the test body or fixture writes; refuses everywhere else"
        ),
    )
    args = parser.parse_args(argv)

    if args.check_manifest:
        try:
            manifest = load_manifest()
            load_toolchain(manifest)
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
                    "toolchain_source_sha256": manifest["toolchain"]["source_sha256"],
                    "isolation_manifest_sha256": manifest["isolation"]["manifest_sha256"],
                    "manifest_sha256": hosted.sha256_file(MANIFEST_PATH),
                },
                sort_keys=True,
            )
        )
        return EXIT_OK

    if not args.prove_disk_round_trip and not args.probe_startup:
        print(
            "REFUSED: dormant D disk foundation. No candidate, arbitrary command "
            "or D write suite is accepted; the round trip and the diagnostic "
            "startup probe are hosted trials only.",
            file=sys.stderr,
        )
        return EXIT_ISOLATION_UNAVAILABLE

    try:
        if args.probe_startup:
            report = probe_startup(environ=environ, platform=platform, euid=euid)
        else:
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
