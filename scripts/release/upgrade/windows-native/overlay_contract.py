#!/usr/bin/env python3
"""Pure Windows two-version overlay contract and verdict (Windows item 6).

This module holds no Windows-only imports. It is the host-agnostic half of a
disposable, hosted-only trial. Historical/default mode answers the original
question for one target: after a real old NSIS install is launched as the
ordinary visible window, does a same-path new NSIS overlay keep a clearly
synthetic settings file, register the new version/path, install the new
executable digest, and show the new ordinary visible window? Neither historical
build has an ordinary Windows preferences provider, so that mode reports only
file survival.

Branch experiment mode (``--mode preferences-key-overlay``) is accepted only
from the exact isolated branch and its exact workflow identity. It expects both
installer snapshots from the pinned reviewed main source, the actual UTF-8 flat
v1 preferences seed, the fixed-target synthetic credential lifecycle through
the runner-only helper, exactly one live PID-owned HWND cropped PNG for the new
launch, and sanitized allowlisted evidence metadata. Human visual review stays
pending; language is never marked from launch/hash/digest alone and UI Key
recovery/read/write is not claimed.

Every expectation is re-derived from the observation plus the committed
packaging config. The observation is produced by ``run_overlay_trial.py`` on a
fresh hosted Windows runner; this module only decides PASS/FAIL.

The trial deliberately does not claim app-level Windows settings retention:
neither version has an ordinary Windows preferences provider. A synthetic file
at ``<FOLDERID_LocalAppData>\\AllotoData\\desktop\\preferences`` is the survivor
witness, and its survival is reported as file survival only. There is no auto
update, signing, upload, release, or production request here.

Usage:
    python3 scripts/release/upgrade/windows-native/overlay_contract.py \
        --reviewed-sha "$REVIEWED_SHA" \
        --observation observation.json \
        --github-summary "$GITHUB_STEP_SUMMARY"

The explicit reviewed SHA must equal the runner ``GITHUB_SHA``, the repository
must be ``alloto-ai/alloto-desktop``, ``GITHUB_REF`` must be trusted main or the
approved parallel branch, and the checked-out HEAD must be that same commit.
The manifest's own ``ref`` values are never enough to call a build reviewed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as base  # noqa: E402  (sibling module)

REPO_ROOT = Path(__file__).absolute().parents[4]
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
WORKSPACE_MANIFEST = REPO_ROOT / "Cargo.toml"

SCHEMA = "alloto.windows-native-overlay.observation.v1"
BUILD_SCHEMA = "alloto.windows-native-overlay-build.v1"
EVIDENCE_SCHEMA = "alloto.windows-preferences-key-overlay.evidence.v1"

# Historical/default mode (main dispatch): the two reviewed sides are the
# V-matrix pair: the pinned old commit is already 0.1.0; the checked-out new
# commit is injected with 0.1.1 inside its disposable snapshot only.
OLD_REF = "9beb297645ec7c97485bffe08283dfecc159bec6cf58e1a4010a649f36ebaeb3"
OLD_VERSION = "0.1.0"
NEW_VERSION = "0.1.1"

# Branch experiment mode (isolated dispatch from exactly this branch): both
# installer snapshots come from the same reviewed main archive source (which
# contains #134's Windows preferences provider and fixed-item removal), stamped
# 0.1.0 and 0.1.1 only inside the disposable snapshots. The trial harness and
# the runner-only credential helper still come from the exact reviewed branch
# HEAD, never from the main archive.
MODE_HISTORICAL = "historical"
MODE_PREFERENCES_KEY = "preferences-key-overlay"
MODES = (MODE_HISTORICAL, MODE_PREFERENCES_KEY)
PREFERENCES_KEY_REF = "refs/heads/desktop-retention/windows-preferences-key-overlay"
PREFERENCES_KEY_SOURCE_REF = (
    "5a3f4639fd841da91439c7899a88cc916418309f7dd3333cc04b96881436b408"
)
WORKFLOW_NAME = "desktop-windows-native-install-layout"
WORKFLOW_PATH = ".github/workflows/desktop-windows-native-install-layout.yml"

# The dispatch may only come from this repository, on trusted main (or the
# historical approved parallel branch) in historical mode, and only from the
# exact isolated experiment branch in preferences-key-overlay mode. The
# explicit reviewed SHA must be the runner's checked-out commit. Self-reported
# refs in a manifest or observation are never enough to call a build "reviewed".
TRUSTED_REPOSITORY = "alloto-ai/alloto-desktop"
TRUSTED_REFS = (
    "refs/heads/main",
    "refs/heads/desktop-retention/round6-windows-overlay",
)
FULL_COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")

# The planned Windows native data layout, mirroring the macOS
# ``.../Alloto/desktop/preferences`` record. Different root, same shape.
DATA_ROOT_PARTS = ("AllotoData", "desktop")
SETTINGS_FILE_NAME = "preferences"
# Historical/default mode's clearly synthetic extension record. It is kept
# byte-for-byte for main dispatches so the historical contract is unchanged.
SETTINGS_SCHEMA_LINES = (
    "version = 1",
    "language = system",
    "sync_new_models = false",
    "auto_update = false",
    "remember_key = false",
    "selected_model = synthetic-not-a-real-model",
    "target_scope = native",
    "synthetic_trial = true",
)
# Branch experiment mode seeds the exact UTF-8 flat v1 record the Windows
# provider reads and writes (no synthetic extension, no BOM, LF newlines). The
# seed is synthetic test data in the observation, but its bytes are the real
# schema: Chinese UI seed plus safe existing flags, no selected model, native
# target scope.
ACTUAL_PREFERENCES_KIND = "actual-preferences-v1"
ACTUAL_PREFERENCES_LINES = (
    "version = 1",
    "language = chinese",
    "sync_new_models = false",
    "auto_update = false",
    "remember_key = false",
    "selected_model =",
    "target_scope = native",
)
# Runner-only Windows credential fixture. The fixed target is Alloto's only
# product target; no other credential is read, enumerated, replaced or removed.
CREDENTIAL_FIXED_TARGET = "ai.alloto.desktop/api-key"
CREDENTIAL_HELPER_EXAMPLE = "windows_overlay_credential_probe"
CREDENTIAL_HELPER_FILENAME = f"{CREDENTIAL_HELPER_EXAMPLE}.exe"
CREDENTIAL_HELPER_BUILD_COMMAND = (
    "cargo build --locked -p alloto-credentials --example "
    f"{CREDENTIAL_HELPER_EXAMPLE} --target"
)
RUST_TARGETS = {
    "windows-x64": "x86_64-pc-windows-msvc",
    "windows-arm64": "aarch64-pc-windows-msvc",
}
RUNNER_ARCH = {"windows-x64": "X64", "windows-arm64": "ARM64"}
# Exact helper lifecycle. ``preflight`` must prove the fixed item is missing
# before any mutation; ``read-old`` is used once before and once after the
# overlay; ``replace`` verifies A->B, ``remove`` verifies B->missing, and
# ``cleanup`` is the final exact-fixture-only pass.
CREDENTIAL_COMMANDS = (
    {"name": "preflight", "command": "preflight", "phase": "before_seed", "outcome": "missing"},
    {"name": "seed", "command": "seed", "phase": "before_old_launch", "outcome": "seeded"},
    {
        "name": "read_old_before_overlay",
        "command": "read-old",
        "phase": "before_overlay",
        "outcome": "match",
    },
    {
        "name": "read_old_after_overlay",
        "command": "read-old",
        "phase": "after_overlay",
        "outcome": "match",
    },
    {"name": "replace", "command": "replace", "phase": "after_new_launch", "outcome": "replaced"},
    {"name": "remove", "command": "remove", "phase": "after_replace", "outcome": "removed"},
    {"name": "cleanup", "command": "cleanup", "phase": "after_remove", "outcome": "clean"},
)
WINDOW_CAPTURE_FILENAME = "new-window.png"
EVIDENCE_FILENAME = "evidence.json"
WINDOW_CAPTURE_MECHANISM = "CopyFromScreen"
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
PNG_CHANNELS = {0: 1, 2: 3, 4: 2, 6: 4}
PNG_MAX_DIMENSION = 16384
PNG_MAX_PIXELS = 33_554_432
PNG_MAX_DECOMPRESSED_BYTES = 134_217_728
HUMAN_REVIEW_PENDING = "pending"
LANGUAGE_CLAIM_PENDING = "not-claimed-pending-human-review"

# The ordinary zero-argument window title in crates/alloto-desktop/src/main.rs.
ORDINARY_WINDOW_TITLE = "Alloto Desktop"
PROBE_WINDOW_TITLE = "Alloto Desktop — D0 probe"
# The NSIS template may terminate a running instance by executable image name,
# so any pre-existing or surviving process with this image name is refused
# before either silent install instead of being killed by this harness.
DESKTOP_EXECUTABLE_NAME = "alloto-desktop.exe"

STEP_ORDER = ("old_install", "old_launch", "new_overlay", "new_launch")
REQUIRED_PRECONDITIONS = (
    "data_parent_absent",
    "default_install_root_absent",
    "alloto_location_key_absent",
    "alloto_uninstall_key_absent",
    "start_menu_destinations_absent",
    "install_paths_not_redirected",
    "no_matching_alloto_process",
)

# PE machine values for the installed executable. The NSIS stub itself is a
# 32-bit installer on every target; the payload architecture is what must match.
PE_MACHINE_ARCH = {0x8664: "x64", 0xAA64: "arm64"}
PE_SIGNATURE = b"PE\0\0"
INSTALLER_TIMEOUT_SECONDS = 900
LAUNCH_TIMEOUT_SECONDS = 120

PENDING = (
    "Neither build has an ordinary Windows preferences provider. The synthetic "
    "settings file is checked for byte/digest survival only; the app is not proven "
    "to read or write Windows settings.",
    "The trial is a manual same-path NSIS overlay on one disposable hosted runner "
    "per target. Automatic update, updater handoff, rollback, interrupted recovery, "
    "and uninstaller cleanup are not exercised.",
    "Only same-architecture overlays are checked: windows-2022 x64 and "
    "windows-11-arm ARM64 are selected independently. A cross-architecture or "
    "OS-minimum upgrade is not exercised.",
    "No signing, notarization, upload, release, deployment, or production endpoint "
    "is used. The packages are unsigned and unpublished.",
    "The app is launched with zero arguments for the ordinary visible window and "
    "then terminated by exact PID; no Settings interaction, OCR, accessibility, or "
    "credential/provider behavior is claimed.",
)

PENDING_PREFERENCES_KEY = (
    "The ordinary app is launched with zero arguments and never clicked or driven. "
    "The captured new-window PNG is retained for later human visual review; no OCR, "
    "Vision, accessibility, or automatic language verdict is run. A language value "
    "is never marked from launch, file hash, or screenshot digest alone.",
    "The seeded UTF-8 flat preferences record is the actual v1 schema, and its exact "
    "before/after SHA-256 is measured, but this trial does not claim Settings UI "
    "editing, Settings navigation, or an app-initiated preference write.",
    "The runner-only credential helper exercises only the fixed Alloto target with a "
    "synthetic fixture: preflight missing, seed, read-old before and after the "
    "overlay, replace, remove, and exact-fixture cleanup. It does not claim UI Key "
    "recovery, Key read/write through the window, another credential target, or a "
    "real API key.",
    "The trial is a manual same-path NSIS overlay on one disposable hosted runner "
    "per target. Automatic update, updater handoff, rollback, interrupted recovery, "
    "and uninstaller cleanup are not exercised.",
    "Only same-architecture overlays are checked: windows-2022 x64 and "
    "windows-11-arm ARM64 are selected independently. A cross-architecture or "
    "OS-minimum upgrade is not exercised.",
    "No signing, notarization, release, deployment, or production endpoint is used. "
    "The packages are unsigned and unpublished; the only uploaded artifact is the "
    "single new-window PNG and its sanitized evidence metadata for this target.",
)


class OverlayContractError(ValueError):
    """A build manifest or observation violates the overlay contract."""


def arch_for_target(target: Any) -> str | None:
    return {"windows-x64": "x64", "windows-arm64": "arm64"}.get(target)


def process_image_matches(image_name: Any) -> bool:
    """True when a running image is the packaged desktop executable."""
    return (
        isinstance(image_name, str)
        and image_name.casefold() == DESKTOP_EXECUTABLE_NAME.casefold()
    )


def plugin_digest_lines(label: str, side: Any) -> list[str]:
    """Publish observed plugin SHA-256 bytes; never a readiness or match gate."""
    entry = side if isinstance(side, dict) else {}
    evidence = entry.get("external_build") if isinstance(entry.get("external_build"), dict) else {}
    search = evidence.get("plugin_search") if isinstance(evidence.get("plugin_search"), dict) else {}
    digests = search.get("sha256")
    if not isinstance(digests, dict):
        return []
    lines: list[str] = []
    for relative in sorted(digests):
        digest = digests[relative]
        if isinstance(relative, str) and base.is_sha256(digest):
            lines.append(
                f"{label} plugin {relative} sha256 {digest} (observed, not a pass gate)"
            )
    return lines


def is_full_commit(value: Any) -> bool:
    return isinstance(value, str) and FULL_COMMIT_RE.fullmatch(value) is not None


def git_head(repo_root: Path) -> str | None:
    """Return the checked-out commit, or None when it cannot be read."""
    result = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    head = result.stdout.strip()
    return head if result.returncode == 0 and is_full_commit(head) else None


def expected_workflow_ref(ref: str = PREFERENCES_KEY_REF) -> str:
    return f"{TRUSTED_REPOSITORY}/{WORKFLOW_PATH}@{ref}"


def dispatch_binding_errors(
    reviewed_sha: Any,
    environ: dict[str, str],
    head: str | None = None,
    *,
    mode: str = MODE_HISTORICAL,
) -> list[str]:
    """Bind the reviewed SHA to the runner identity and the checked-out HEAD.

    Historical/default mode keeps the existing main/historical-branch binding.
    The branch experiment additionally requires the exact workflow identity,
    manual event, repository and isolated branch ref; main cannot run the
    experiment mode and the experiment branch cannot fall back to historical
    mode.
    """
    if mode not in MODES:
        return [f"overlay mode {mode!r} is not one of {list(MODES)}"]
    if not is_full_commit(reviewed_sha):
        return [
            "reviewed dispatch SHA must be a full lowercase 40 or 64 character commit, "
            f"got {reviewed_sha!r}"
        ]
    errors: list[str] = []
    if environ.get("GITHUB_SHA") != reviewed_sha:
        errors.append(
            f"reviewed dispatch SHA {reviewed_sha!r} is not the runner GITHUB_SHA "
            f"{environ.get('GITHUB_SHA')!r}; the reviewed input must equal the dispatched commit"
        )
    if environ.get("GITHUB_REPOSITORY") != TRUSTED_REPOSITORY:
        errors.append(
            f"GITHUB_REPOSITORY {environ.get('GITHUB_REPOSITORY')!r} is not the trusted "
            f"{TRUSTED_REPOSITORY!r}"
        )
    if mode == MODE_PREFERENCES_KEY:
        if environ.get("GITHUB_REF") != PREFERENCES_KEY_REF:
            errors.append(
                f"GITHUB_REF {environ.get('GITHUB_REF')!r} is not the isolated experiment "
                f"branch {PREFERENCES_KEY_REF!r}"
            )
        if environ.get("GITHUB_WORKFLOW") != WORKFLOW_NAME:
            errors.append(
                f"GITHUB_WORKFLOW {environ.get('GITHUB_WORKFLOW')!r} is not the exact "
                f"workflow {WORKFLOW_NAME!r}"
            )
        expected_ref = expected_workflow_ref(PREFERENCES_KEY_REF)
        if environ.get("GITHUB_WORKFLOW_REF") != expected_ref:
            errors.append(
                f"GITHUB_WORKFLOW_REF {environ.get('GITHUB_WORKFLOW_REF')!r} is not the "
                f"exact branch workflow {expected_ref!r}"
            )
        if environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
            errors.append(
                f"GITHUB_EVENT_NAME {environ.get('GITHUB_EVENT_NAME')!r} is not a manual "
                "workflow_dispatch"
            )
    elif environ.get("GITHUB_REF") not in TRUSTED_REFS:
        errors.append(
            f"GITHUB_REF {environ.get('GITHUB_REF')!r} is not trusted main or the approved "
            f"historical parallel branch {list(TRUSTED_REFS)}"
        )
    if not is_full_commit(head):
        errors.append(
            "cannot confirm the checked-out HEAD; refusing to claim a reviewed commit"
        )
    elif head != reviewed_sha:
        errors.append(
            f"checked-out HEAD {head!r} is not the reviewed dispatch SHA {reviewed_sha!r}"
        )
    return errors


def expected_installer_name(version: str, arch: str) -> str:
    return f"alloto-desktop_{version}_{arch}-setup.exe"


def pe_machine_from_bytes(data: bytes) -> int | None:
    """Return the PE COFF Machine field, or None for a non-PE image."""
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    offset = struct.unpack_from("<I", data, 0x3C)[0]
    if offset <= 0 or offset + 6 > len(data):
        return None
    if data[offset : offset + 4] != PE_SIGNATURE:
        return None
    return struct.unpack_from("<H", data, offset + 4)[0]


def pe_arch_from_bytes(data: bytes) -> str | None:
    machine = pe_machine_from_bytes(data)
    return PE_MACHINE_ARCH.get(machine) if machine is not None else None


def pe_arch(path: Path) -> str | None:
    """Read only the PE header of a regular file; never load or execute it."""
    candidate = Path(path)
    if candidate.is_symlink() or not candidate.is_file():
        return None
    try:
        with candidate.open("rb") as stream:
            header = stream.read(0x40)
            if len(header) < 0x40:
                return None
            offset = struct.unpack_from("<I", header, 0x3C)[0]
            if offset <= 0:
                return None
            stream.seek(offset)
            signature = stream.read(6)
    except OSError:
        return None
    if len(signature) < 6 or signature[:4] != PE_SIGNATURE:
        return None
    machine = struct.unpack_from("<H", signature, 4)[0]
    return PE_MACHINE_ARCH.get(machine)


def settings_payload(nonce: str, mode: str = MODE_HISTORICAL) -> bytes:
    """Return the exact seed bytes for the selected overlay mode.

    Historical/default mode keeps the clearly synthetic extension record with
    ``synthetic_trial = true``. Branch experiment mode uses the actual UTF-8
    flat v1 record (Chinese seed, safe flags, empty selected model, native
    scope) without a synthetic extension. The run nonce is recorded in the
    observation, never in the file.
    """
    if mode == MODE_PREFERENCES_KEY:
        return actual_preferences_payload()
    if mode != MODE_HISTORICAL:
        raise OverlayContractError(f"unknown overlay mode {mode!r}")
    return ("\n".join(SETTINGS_SCHEMA_LINES) + "\n").encode("utf-8")


def actual_preferences_payload() -> bytes:
    """Exact UTF-8 bytes of the branch experiment's seeded v1 record."""
    return ("\n".join(ACTUAL_PREFERENCES_LINES) + "\n").encode("utf-8")


def _mapping(value: Any, label: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{label}: expected an object")
        return {}
    return value


def _side_errors(
    side: Any,
    label: str,
    arch: str | None,
    versions: dict[str, str],
    expected_ref: str,
    expected_ref_label: str,
) -> list[str]:
    errors: list[str] = []
    entry = _mapping(side, label, errors)
    if entry.get("version") != versions[label]:
        errors.append(
            f"{label}.version {entry.get('version')!r} is not the reviewed "
            f"{versions[label]!r}"
        )
    ref = entry.get("ref")
    if ref != expected_ref:
        errors.append(
            f"{label}.ref {ref!r} is not the {expected_ref_label} {expected_ref!r}"
        )
    if arch is not None:
        expected = expected_installer_name(versions[label], arch)
        installer = _mapping(entry.get("installer"), f"{label}.installer", errors)
        if installer.get("name") != expected:
            errors.append(
                f"{label}.installer.name {installer.get('name')!r} is not the packaged "
                f"{expected!r}"
            )
        if not base.is_sha256(installer.get("sha256")):
            errors.append(f"{label}.installer.sha256 is not a lowercase 64-hex digest")
        if not isinstance(installer.get("bytes"), int) or installer.get("bytes", 0) <= 0:
            errors.append(f"{label}.installer.bytes must be a positive integer")
        staged = _mapping(entry.get("staged_binary"), f"{label}.staged_binary", errors)
        if not base.is_sha256(staged.get("sha256")):
            errors.append(f"{label}.staged_binary.sha256 is not a lowercase 64-hex digest")
        if staged.get("pe_machine") != arch:
            errors.append(
                f"{label}.staged_binary.pe_machine {staged.get('pe_machine')!r} does not "
                f"match target architecture {arch!r}"
            )
    if entry.get("crate_archive_sha256") != base.PINNED_CRATE_SHA256:
        errors.append(
            f"{label} cargo-packager crate archive digest does not match the pinned "
            f"{base.PINNED_CRATE_SHA256}"
        )
    if entry.get("template_sha256") != base.PINNED_NSIS_TEMPLATE_SHA256:
        errors.append(
            f"{label} NSIS installer template digest does not match the pinned "
            f"{base.PINNED_NSIS_TEMPLATE_SHA256}"
        )
    installer = entry.get("installer") if isinstance(entry.get("installer"), dict) else {}
    evidence = entry.get("external_build")
    build_errors = base.external_build_errors(evidence, installer.get("name"))
    errors.extend(f"{label}: {error}" for error in build_errors)
    if isinstance(evidence, dict):
        rebuilt = evidence.get("rebuilt") if isinstance(evidence.get("rebuilt"), dict) else {}
        built = (
            evidence.get("cargo_packager_built")
            if isinstance(evidence.get("cargo_packager_built"), dict)
            else {}
        )
        if rebuilt.get("sha256") != installer.get("sha256"):
            errors.append(
                f"{label}: the installer is not the external-compiler rebuild recorded "
                "by external_nsis.py"
            )
        if built.get("sha256") == installer.get("sha256"):
            errors.append(
                f"{label}: the installer is cargo-packager's own build, which is "
                "quarantined and must never be installed"
            )
    return errors


def build_errors(
    manifest: Any,
    target: Any,
    old_version: str = OLD_VERSION,
    new_version: str = NEW_VERSION,
    *,
    reviewed_sha: str,
    mode: str = MODE_HISTORICAL,
) -> list[str]:
    """Validate the two-version build manifest before any install runs."""
    errors: list[str] = []
    entry = _mapping(manifest, "build", errors)
    if mode not in MODES:
        errors.append(f"overlay mode {mode!r} is not one of {list(MODES)}")
    if entry.get("schema") != BUILD_SCHEMA:
        errors.append(
            f"build.schema must be {BUILD_SCHEMA!r}, got {entry.get('schema')!r}"
        )
    arch = arch_for_target(target)
    if arch is None:
        return [*errors, f"target {target!r} is not windows-x64 or windows-arm64"]
    if not is_full_commit(reviewed_sha):
        errors.append(f"a full reviewed dispatch SHA is required, got {reviewed_sha!r}")
    if entry.get("reviewed_sha") != reviewed_sha:
        errors.append(
            f"build.reviewed_sha {entry.get('reviewed_sha')!r} is not the reviewed "
            f"dispatch SHA {reviewed_sha!r}"
        )
    if entry.get("target") != target:
        errors.append(f"build.target {entry.get('target')!r} is not the requested {target!r}")
    if entry.get("arch") != arch:
        errors.append(f"build.arch {entry.get('arch')!r} is not {arch!r}")
    recorded_mode = entry.get("mode")
    if mode == MODE_PREFERENCES_KEY:
        if recorded_mode != MODE_PREFERENCES_KEY:
            errors.append(
                f"build.mode {recorded_mode!r} is not {MODE_PREFERENCES_KEY!r}; "
                "a historical manifest cannot drive the branch experiment"
            )
        if entry.get("source_ref") != PREFERENCES_KEY_SOURCE_REF:
            errors.append(
                f"build.source_ref {entry.get('source_ref')!r} is not the pinned reviewed "
                f"main source {PREFERENCES_KEY_SOURCE_REF!r}"
            )
        if old_version != OLD_VERSION or new_version != NEW_VERSION:
            errors.append(
                f"the branch experiment versions are fixed at {OLD_VERSION} and "
                f"{NEW_VERSION}, got {old_version!r} and {new_version!r}"
            )
        old_expected_ref = PREFERENCES_KEY_SOURCE_REF
        new_expected_ref = PREFERENCES_KEY_SOURCE_REF
        old_ref_label = "pinned reviewed main source"
        new_ref_label = "pinned reviewed main source"
    else:
        if recorded_mode not in (None, MODE_HISTORICAL):
            errors.append(
                f"build.mode {recorded_mode!r} is not historical/default; a branch "
                "experiment manifest cannot drive historical mode"
            )
        old_expected_ref = OLD_REF
        new_expected_ref = reviewed_sha
        old_ref_label = "pinned reviewed old commit"
        new_ref_label = "reviewed dispatch SHA"
    versions = {"old": old_version, "new": new_version}
    if old_version == new_version:
        errors.append("the two reviewed versions must differ")
    errors.extend(
        _side_errors(
            entry.get("old"), "old", arch, versions, old_expected_ref, old_ref_label
        )
    )
    errors.extend(
        _side_errors(
            entry.get("new"), "new", arch, versions, new_expected_ref, new_ref_label
        )
    )
    old = entry.get("old") if isinstance(entry.get("old"), dict) else {}
    new = entry.get("new") if isinstance(entry.get("new"), dict) else {}
    if isinstance(old, dict) and isinstance(new, dict):
        if mode == MODE_HISTORICAL and old.get("ref") == new.get("ref"):
            errors.append("old and new must be distinct reviewed commits")
        if old.get("installer", {}).get("sha256") == new.get("installer", {}).get("sha256"):
            errors.append("old and new installer digests are identical")
        if (
            old.get("staged_binary", {}).get("sha256")
            == new.get("staged_binary", {}).get("sha256")
        ):
            errors.append("old and new staged executable digests are identical")
    tool = _mapping(entry.get("tool"), "build.tool", errors)
    if tool.get("version") != base.PINNED_TOOL_VERSION:
        errors.append(
            f"build.tool.version {tool.get('version')!r} is not {base.PINNED_TOOL_VERSION!r}"
        )
    return errors


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _window_capture_errors(
    capture: Any,
    label: str,
    pid: Any,
    hwnd: Any,
    errors: list[str],
) -> None:
    record = _mapping(capture, f"{label}.launch.window_capture", errors)
    if record.get("captured") is not True:
        errors.append(f"{label}: the new-window PNG was not captured while live")
    if record.get("filename") != WINDOW_CAPTURE_FILENAME:
        errors.append(
            f"{label}: window capture filename {record.get('filename')!r} is not "
            f"{WINDOW_CAPTURE_FILENAME!r}"
        )
    if not base.is_sha256(record.get("png_sha256")):
        errors.append(f"{label}: window capture png_sha256 is not a lowercase 64-hex digest")
    if not _positive_int(record.get("png_bytes")):
        errors.append(f"{label}: window capture png_bytes must be a positive integer")
    if record.get("post_stop_sha256") != record.get("png_sha256"):
        errors.append(
            f"{label}: the captured PNG digest changed before the trial ended "
            f"({record.get('post_stop_sha256')!r} != {record.get('png_sha256')!r})"
        )
    if not _positive_int(record.get("hwnd")) or record.get("hwnd") != hwnd:
        errors.append(f"{label}: window capture hwnd does not match the verified PID-owned HWND")
    if record.get("pid") != pid:
        errors.append(f"{label}: window capture pid does not match the launched pid")
    if record.get("title") != ORDINARY_WINDOW_TITLE:
        errors.append(f"{label}: window capture title is not {ORDINARY_WINDOW_TITLE!r}")
    for flag, message in (
        ("visible", "window was not verified visible at capture"),
        ("owned_by_pid", "window was not verified owned by the launched pid at capture"),
        ("live", "window was not verified live at capture"),
        ("captured_before_stop", "PNG was not captured before the exact-pid stop"),
        ("cropped_to_hwnd", "PNG was not cropped to the verified HWND bounds"),
    ):
        if record.get(flag) is not True:
            errors.append(f"{label}: {message}")
    if record.get("mechanism") != WINDOW_CAPTURE_MECHANISM:
        errors.append(
            f"{label}: window capture mechanism {record.get('mechanism')!r} is not "
            f"{WINDOW_CAPTURE_MECHANISM!r}"
        )
    rect = record.get("rect")
    if not isinstance(rect, dict):
        errors.append(f"{label}: window capture rect must be an object")
        rect = {}
    left, top = rect.get("left"), rect.get("top")
    right, bottom = rect.get("right"), rect.get("bottom")
    width, height = rect.get("width"), rect.get("height")
    if not all(isinstance(value, int) and not isinstance(value, bool) for value in (left, top, right, bottom)):
        errors.append(f"{label}: window capture rect bounds must be integers")
    elif right <= left or bottom <= top:
        errors.append(f"{label}: window capture rect is empty")
    elif width != right - left or height != bottom - top:
        errors.append(f"{label}: window capture rect width/height do not match its bounds")
    if not _positive_int(width) or not _positive_int(height):
        errors.append(f"{label}: window capture width/height must be positive integers")
    if record.get("width") != width or record.get("height") != height:
        errors.append(f"{label}: window capture PNG dimensions do not match the HWND crop")
    if record.get("human_visual_review") != HUMAN_REVIEW_PENDING:
        errors.append(
            f"{label}: window capture human_visual_review must be "
            f"{HUMAN_REVIEW_PENDING!r}; language is not marked from launch or digest"
        )
    if record.get("language_claim") != LANGUAGE_CLAIM_PENDING:
        errors.append(
            f"{label}: window capture language_claim must be "
            f"{LANGUAGE_CLAIM_PENDING!r}; language is not marked from launch or digest"
        )


def _launch_errors(
    launch: Any,
    label: str,
    side: dict[str, Any],
    arch: str | None,
    root: base.WinPath | None,
    errors: list[str],
    *,
    require_capture: bool = False,
    forbid_capture: bool = False,
) -> None:
    record = _mapping(launch, f"{label}.launch", errors)
    if record.get("ordinary") is not True:
        errors.append(f"{label}: the app must be launched as the ordinary process")
    if record.get("probe") is not False:
        errors.append(f"{label}: the probe build/arguments must not be used")
    pid = record.get("pid")
    if not isinstance(pid, int) or pid <= 0:
        errors.append(f"{label}: launched pid must be a positive integer")
    staged = side.get("staged_binary") if isinstance(side.get("staged_binary"), dict) else {}
    if record.get("exe_sha256") != staged.get("sha256"):
        errors.append(
            f"{label}: launched executable digest {record.get('exe_sha256')!r} is not the "
            f"packaged staged digest {staged.get('sha256')!r}"
        )
    if arch is not None and record.get("exe_pe_machine") != arch:
        errors.append(
            f"{label}: launched executable PE architecture {record.get('exe_pe_machine')!r} "
            f"does not match {arch!r}"
        )
    if root is not None:
        try:
            exe = base.parse_windows_path(record.get("exe_path"), f"{label}.launch.exe_path")
        except base.ContractError as exc:
            errors.append(str(exc))
        else:
            expected = base.join_windows(root, "alloto-desktop.exe")
            if not base.same_path(exe, expected):
                errors.append(
                    f"{label}: launched executable {exe} is not the installed {expected}"
                )
    window = _mapping(record.get("visible_window"), f"{label}.launch.visible_window", errors)
    if window.get("found") is not True:
        errors.append(f"{label}: no ordinary visible window was observed")
    if window.get("pid") != pid:
        errors.append(f"{label}: the visible window pid does not match the launched pid")
    if window.get("title") != ORDINARY_WINDOW_TITLE:
        errors.append(
            f"{label}: visible window title {window.get('title')!r} is not the ordinary "
            f"{ORDINARY_WINDOW_TITLE!r}"
        )
    if window.get("visible") is not True:
        errors.append(f"{label}: the ordinary window was not visible")
    stop = _mapping(record.get("stop"), f"{label}.launch.stop", errors)
    if stop.get("terminated") is not True:
        errors.append(f"{label}: the exact launched pid was not terminated")
    capture = record.get("window_capture")
    if forbid_capture and capture not in (None, {}):
        errors.append(
            f"{label}: only the new launch may capture a PNG; the old launch must not "
            "produce a second image for this target"
        )
    if require_capture:
        _window_capture_errors(capture, label, pid, window.get("hwnd"), errors)


def helper_guard(environ: dict[str, str]) -> dict[str, str | None]:
    """Record only the exact environment fields the runner-only helper guards."""
    return {
        "actions": environ.get("GITHUB_ACTIONS"),
        "workflow": environ.get("GITHUB_WORKFLOW"),
        "workflow_ref": environ.get("GITHUB_WORKFLOW_REF"),
        "repository": environ.get("GITHUB_REPOSITORY"),
        "ref": environ.get("GITHUB_REF"),
        "sha": environ.get("GITHUB_SHA"),
        "runner_environment": environ.get("RUNNER_ENVIRONMENT"),
        "runner_os": environ.get("RUNNER_OS"),
        "runner_arch": environ.get("RUNNER_ARCH"),
    }


def helper_guard_errors(
    guard: Any, target: Any, reviewed_sha: str
) -> list[str]:
    errors: list[str] = []
    record = guard if isinstance(guard, dict) else {}
    expected_guard: dict[str, Any] = {
        "actions": "true",
        "workflow": WORKFLOW_NAME,
        "workflow_ref": expected_workflow_ref(PREFERENCES_KEY_REF),
        "repository": TRUSTED_REPOSITORY,
        "ref": PREFERENCES_KEY_REF,
        "sha": reviewed_sha,
        "runner_environment": "github-hosted",
        "runner_os": "Windows",
    }
    if target in RUNNER_ARCH:
        expected_guard["runner_arch"] = RUNNER_ARCH[target]
    for field, expected in expected_guard.items():
        if record.get(field) != expected:
            errors.append(
                f"credential.guard.{field} {record.get(field)!r} is not the exact guarded "
                f"value {expected!r}"
            )
    return errors


def _credential_errors(
    credential: Any,
    target: Any,
    arch: str | None,
    reviewed_sha: str,
    errors: list[str],
) -> None:
    record = _mapping(credential, "observation.credential", errors)
    if record.get("fixture") != "synthetic-windows-overlay":
        errors.append("credential.fixture must identify the synthetic Windows overlay fixture")
    if record.get("target") != CREDENTIAL_FIXED_TARGET:
        errors.append(
            f"credential.target {record.get('target')!r} is not the fixed Alloto target "
            f"{CREDENTIAL_FIXED_TARGET!r}"
        )
    if record.get("preflight_before_mutation") is not True:
        errors.append(
            "credential.preflight_before_mutation must be true; the exact fixed item must "
            "be proven missing before any seed/replace/remove mutation"
        )

    helper = _mapping(record.get("helper"), "credential.helper", errors)
    if helper.get("example") != CREDENTIAL_HELPER_EXAMPLE:
        errors.append(
            f"credential.helper.example {helper.get('example')!r} is not "
            f"{CREDENTIAL_HELPER_EXAMPLE!r}"
        )
    if helper.get("filename") != CREDENTIAL_HELPER_FILENAME:
        errors.append(
            f"credential.helper.filename {helper.get('filename')!r} is not "
            f"{CREDENTIAL_HELPER_FILENAME!r}"
        )
    if not base.is_sha256(helper.get("sha256")):
        errors.append("credential.helper.sha256 is not a lowercase 64-hex digest")
    if helper.get("pe_machine") != arch:
        errors.append(
            f"credential.helper.pe_machine {helper.get('pe_machine')!r} does not match "
            f"target architecture {arch!r}"
        )
    if helper.get("source_sha") != reviewed_sha:
        errors.append(
            f"credential.helper.source_sha {helper.get('source_sha')!r} is not the exact "
            f"reviewed trial commit {reviewed_sha!r}"
        )
    if target in RUST_TARGETS:
        try:
            helper_path = base.parse_windows_path(helper.get("path"), "credential.helper.path")
        except base.ContractError as exc:
            errors.append(str(exc))
        else:
            expected_tail = (
                "target",
                RUST_TARGETS[target],
                "debug",
                "examples",
                CREDENTIAL_HELPER_FILENAME,
            )
            actual_tail = tuple(part.casefold() for part in helper_path.parts[-len(expected_tail):])
            if actual_tail != tuple(part.casefold() for part in expected_tail):
                errors.append(
                    f"credential.helper.path {helper_path} is not the native-target example "
                    f"under the checked-out trial target/{RUST_TARGETS[target]}/debug/examples"
                )

    guard = _mapping(record.get("guard"), "credential.guard", errors)
    errors.extend(helper_guard_errors(guard, target, reviewed_sha))

    commands = record.get("commands")
    if not isinstance(commands, list):
        errors.append("credential.commands must be a list")
        return
    if len(commands) != len(CREDENTIAL_COMMANDS):
        errors.append(
            f"credential.commands must contain exactly {len(CREDENTIAL_COMMANDS)} helper "
            f"invocations, got {len(commands)}"
        )
    previous_finished: float | None = None
    for index, expected in enumerate(CREDENTIAL_COMMANDS):
        item = commands[index] if index < len(commands) else None
        if not isinstance(item, dict):
            errors.append(f"credential.commands[{index}] must be an object")
            continue
        label = f"credential.{expected['name']}"
        for field in ("name", "command", "phase", "outcome"):
            if item.get(field) != expected[field]:
                errors.append(
                    f"{label}.{field} {item.get(field)!r} is not {expected[field]!r}"
                )
        if item.get("exit_code") != 0:
            errors.append(f"{label}: helper exit code is {item.get('exit_code')!r}, expected 0")
        started, finished = item.get("started_unix"), item.get("finished_unix")
        if not isinstance(started, (int, float)) or isinstance(started, bool) or started <= 0:
            errors.append(f"{label}: started_unix must be a positive number")
        if not isinstance(finished, (int, float)) or isinstance(finished, bool) or finished <= 0:
            errors.append(f"{label}: finished_unix must be a positive number")
        if (
            isinstance(started, (int, float))
            and isinstance(finished, (int, float))
            and not isinstance(started, bool)
            and not isinstance(finished, bool)
        ):
            if finished < started:
                errors.append(f"{label}: finished_unix is before started_unix")
            if previous_finished is not None and started < previous_finished:
                errors.append(f"{label}: helper commands overlap or are out of order")
            previous_finished = finished
        if expected["name"] == "cleanup" and item.get("exact_fixture_only") is not True:
            errors.append(
                "credential.cleanup.exact_fixture_only must be true; cleanup may touch "
                "only the exact synthetic fixture"
            )


def _settings_expected(
    mode: str, nonce: Any
) -> tuple[bytes, str] | None:
    if mode == MODE_PREFERENCES_KEY:
        payload = actual_preferences_payload()
    else:
        if not isinstance(nonce, str):
            return None
        payload = settings_payload(nonce, mode)
    return payload, hashlib.sha256(payload).hexdigest()


def build_evidence_metadata(observation: Any) -> dict[str, Any]:
    """Return the sanitized, allowlisted artifact metadata for a branch run.

    Only canonical facts are copied. Helper stdout/stderr, raw environment,
    registry dumps and any credential bytes are never included.
    """
    obs = observation if isinstance(observation, dict) else {}
    build = obs.get("build") if isinstance(obs.get("build"), dict) else {}
    old = build.get("old") if isinstance(build.get("old"), dict) else {}
    new = build.get("new") if isinstance(build.get("new"), dict) else {}
    settings = obs.get("settings") if isinstance(obs.get("settings"), dict) else {}
    credential = obs.get("credential") if isinstance(obs.get("credential"), dict) else {}
    helper = credential.get("helper") if isinstance(credential.get("helper"), dict) else {}
    steps = obs.get("steps") if isinstance(obs.get("steps"), list) else []
    new_launch_step = next(
        (
            step
            for step in steps
            if isinstance(step, dict) and step.get("name") == "new_launch"
        ),
        {},
    )
    launch = (
        new_launch_step.get("launch")
        if isinstance(new_launch_step.get("launch"), dict)
        else {}
    )
    window = (
        launch.get("visible_window")
        if isinstance(launch.get("visible_window"), dict)
        else {}
    )
    capture = (
        launch.get("window_capture")
        if isinstance(launch.get("window_capture"), dict)
        else {}
    )
    commands = credential.get("commands") if isinstance(credential.get("commands"), list) else []
    target = obs.get("target")
    initial = settings.get("initial_sha256")
    final = settings.get("final_sha256")
    return {
        "schema": EVIDENCE_SCHEMA,
        "mode": MODE_PREFERENCES_KEY,
        "target": target,
        "arch": arch_for_target(target),
        "reviewed_sha": build.get("reviewed_sha"),
        "source_ref": build.get("source_ref"),
        "versions": {"old": old.get("version"), "new": new.get("version")},
        "installers": {
            "old_sha256": (old.get("installer") or {}).get("sha256")
            if isinstance(old.get("installer"), dict)
            else None,
            "new_sha256": (new.get("installer") or {}).get("sha256")
            if isinstance(new.get("installer"), dict)
            else None,
        },
        "preferences": {
            "path": settings.get("path"),
            "payload_kind": settings.get("payload_kind"),
            "initial_sha256": initial,
            "final_sha256": final,
            "unchanged": initial == final,
        },
        "credential": {
            "target": credential.get("target"),
            "helper_sha256": helper.get("sha256"),
            "helper_pe_machine": helper.get("pe_machine"),
            "preflight_before_mutation": credential.get("preflight_before_mutation"),
            "commands": [
                {
                    "name": item.get("name"),
                    "command": item.get("command"),
                    "phase": item.get("phase"),
                    "outcome": item.get("outcome"),
                }
                for item in commands
                if isinstance(item, dict)
            ],
        },
        "window": {
            "pid": launch.get("pid"),
            "hwnd": window.get("hwnd"),
            "title": window.get("title"),
            "rect": capture.get("rect"),
            "png": capture.get("filename"),
            "png_sha256": capture.get("png_sha256"),
            "png_bytes": capture.get("png_bytes"),
            "width": capture.get("width"),
            "height": capture.get("height"),
            "mechanism": capture.get("mechanism"),
            "captured_before_stop": capture.get("captured_before_stop"),
            "human_visual_review": HUMAN_REVIEW_PENDING,
            "language_claim": LANGUAGE_CLAIM_PENDING,
        },
        "non_claims": list(PENDING_PREFERENCES_KEY),
    }


def _png_dimensions(raw: bytes) -> tuple[int, int]:
    """Sanity-decode one non-interlaced 8-bit PNG and return its dimensions.

    Only the narrow PNG shape produced by the hosted Windows capture is
    accepted, with explicit dimension and decompression bounds checked before
    any IDAT data is inflated.
    """
    if not raw.startswith(PNG_SIGNATURE):
        raise ValueError("missing PNG signature")
    position = len(PNG_SIGNATURE)
    width = height = None
    row_bytes = expected_size = 0
    color_type = None
    saw_ihdr = saw_plte = saw_idat = saw_iend = False
    idat_closed = False
    idat_parts: list[bytes] = []
    while position < len(raw):
        if len(raw) - position < 12:
            raise ValueError("truncated PNG chunk header")
        length = struct.unpack_from(">I", raw, position)[0]
        end = position + 12 + length
        if length > 0x7FFFFFFF or end > len(raw):
            raise ValueError("truncated PNG chunk data")
        kind = raw[position + 4 : position + 8]
        data = raw[position + 8 : position + 8 + length]
        stored_crc = struct.unpack_from(">I", raw, position + 8 + length)[0]
        if zlib.crc32(kind + data) & 0xFFFFFFFF != stored_crc:
            raise ValueError(f"PNG chunk {kind!r} has an invalid CRC")
        position = end
        if not kind.isalpha():
            raise ValueError(f"invalid PNG chunk type {kind!r}")
        if not saw_ihdr and kind != b"IHDR":
            raise ValueError("PNG must start with IHDR")
        if kind == b"IHDR":
            if saw_ihdr:
                raise ValueError("duplicate IHDR chunk")
            if length != 13:
                raise ValueError("IHDR chunk has the wrong length")
            (
                width,
                height,
                bit_depth,
                color_type,
                compression,
                filter_method,
                interlace,
            ) = struct.unpack(">IIBBBBB", data)
            if bit_depth != 8:
                raise ValueError(f"unsupported PNG bit depth {bit_depth}")
            if color_type not in PNG_CHANNELS:
                raise ValueError(f"unsupported PNG color type {color_type}")
            if compression != 0 or filter_method != 0 or interlace != 0:
                raise ValueError("unsupported PNG compression, filter, or interlace")
            if width <= 0 or height <= 0:
                raise ValueError("PNG dimensions must be positive")
            if width > PNG_MAX_DIMENSION or height > PNG_MAX_DIMENSION:
                raise ValueError(
                    f"PNG dimensions {width}x{height} exceed the "
                    f"{PNG_MAX_DIMENSION} pixel bound"
                )
            if width * height > PNG_MAX_PIXELS:
                raise ValueError(
                    f"PNG pixel count {width * height} exceeds the "
                    f"{PNG_MAX_PIXELS} pixel bound"
                )
            row_bytes = width * PNG_CHANNELS[color_type]
            expected_size = height * (row_bytes + 1)
            if expected_size > PNG_MAX_DECOMPRESSED_BYTES:
                raise ValueError(
                    f"PNG decompressed size {expected_size} exceeds the "
                    f"{PNG_MAX_DECOMPRESSED_BYTES} byte bound"
                )
            saw_ihdr = True
        elif kind == b"PLTE":
            if saw_idat or saw_plte:
                raise ValueError("misplaced or duplicate PLTE chunk")
            if length == 0 or length % 3 != 0 or length > 768:
                raise ValueError("invalid PLTE chunk")
            saw_plte = True
        elif kind == b"IDAT":
            if not saw_ihdr:
                raise ValueError("IDAT before IHDR")
            if idat_closed:
                raise ValueError("non-consecutive IDAT chunks")
            saw_idat = True
            idat_parts.append(data)
        elif kind == b"IEND":
            if length != 0:
                raise ValueError("IEND chunk is not empty")
            if not saw_idat:
                raise ValueError("PNG has no IDAT data")
            saw_iend = True
            break
        else:
            if saw_idat:
                idat_closed = True
            if 65 <= kind[0] <= 90:
                raise ValueError(f"unknown critical PNG chunk {kind!r}")
    if not saw_iend:
        raise ValueError("PNG is missing IEND")
    if position != len(raw):
        raise ValueError("PNG has trailing bytes after IEND")
    if not saw_ihdr or width is None or height is None:
        raise ValueError("PNG is missing IHDR")
    compressed = b"".join(idat_parts)
    if len(compressed) > PNG_MAX_DECOMPRESSED_BYTES:
        raise ValueError("PNG compressed data exceeds the decompression bound")
    decompressor = zlib.decompressobj()
    output = bytearray()
    pending = compressed
    try:
        while True:
            limit = expected_size + 1 - len(output)
            if limit <= 0:
                raise ValueError("PNG decompressed data exceeds the declared dimensions")
            output.extend(decompressor.decompress(pending, limit))
            if len(output) > expected_size:
                raise ValueError("PNG decompressed data exceeds the declared dimensions")
            if decompressor.eof:
                if decompressor.unused_data:
                    raise ValueError("PNG has trailing compressed data")
                break
            if decompressor.unconsumed_tail:
                pending = decompressor.unconsumed_tail
                continue
            pending = b""
            output.extend(decompressor.flush())
            if len(output) > expected_size:
                raise ValueError("PNG decompressed data exceeds the declared dimensions")
            if not decompressor.eof:
                raise ValueError("PNG compressed data is truncated")
            break
    except zlib.error as exc:
        raise ValueError(f"PNG compressed data is invalid: {exc}") from exc
    if len(output) != expected_size:
        raise ValueError(
            f"PNG decompressed size {len(output)} does not match the declared "
            f"{expected_size} bytes"
        )
    for row in range(height):
        filter_type = output[row * (row_bytes + 1)]
        if filter_type > 4:
            raise ValueError(f"PNG row {row} has invalid filter type {filter_type}")
    return width, height


def verify_evidence_dir(evidence_dir: Path, observation: Any) -> list[str]:
    """Re-hash and sanity-decode the single PNG and compare sanitized metadata."""
    errors: list[str] = []
    directory = Path(evidence_dir)
    if directory.is_symlink() or not directory.is_dir():
        return [f"evidence directory is not a regular directory: {directory}"]
    entries: list[Path] = []
    try:
        for entry in sorted(directory.iterdir()):
            if entry.is_symlink() or not entry.is_file():
                errors.append(f"evidence entry is not a regular file: {entry.name}")
                continue
            entries.append(entry)
    except OSError as exc:
        return [f"cannot list evidence directory {directory}: {exc}"]
    names = sorted(entry.name for entry in entries)
    expected_names = sorted([WINDOW_CAPTURE_FILENAME, EVIDENCE_FILENAME])
    if names != expected_names:
        errors.append(
            f"evidence directory must contain exactly one PNG and one metadata file "
            f"{expected_names}, got {names}"
        )
    png = directory / WINDOW_CAPTURE_FILENAME
    metadata = directory / EVIDENCE_FILENAME
    obs = observation if isinstance(observation, dict) else {}
    steps = obs.get("steps") if isinstance(obs.get("steps"), list) else []
    new_launch_step = next(
        (
            step
            for step in steps
            if isinstance(step, dict) and step.get("name") == "new_launch"
        ),
        {},
    )
    launch = (
        new_launch_step.get("launch")
        if isinstance(new_launch_step.get("launch"), dict)
        else {}
    )
    capture = (
        launch.get("window_capture")
        if isinstance(launch.get("window_capture"), dict)
        else {}
    )
    if png.is_file() and not png.is_symlink():
        raw = png.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        if digest != capture.get("png_sha256"):
            errors.append(
                f"evidence PNG digest {digest} does not match the captured digest "
                f"{capture.get('png_sha256')!r}"
            )
        if len(raw) != capture.get("png_bytes"):
            errors.append(
                f"evidence PNG byte count {len(raw)} does not match the captured byte count "
                f"{capture.get('png_bytes')!r}"
            )
        try:
            decoded_width, decoded_height = _png_dimensions(raw)
        except ValueError as exc:
            errors.append(f"evidence PNG is not a decodable PNG: {exc}")
        else:
            width, height = capture.get("width"), capture.get("height")
            if not _positive_int(width) or not _positive_int(height):
                errors.append(
                    "evidence PNG crop dimensions are missing or not positive integers"
                )
            elif decoded_width != width or decoded_height != height:
                errors.append(
                    f"evidence PNG dimensions {decoded_width}x{decoded_height} do not "
                    f"match the live HWND crop {width}x{height}"
                )
    else:
        errors.append(f"evidence PNG is missing: {png}")
    if metadata.is_file() and not metadata.is_symlink():
        try:
            actual = json.loads(metadata.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"cannot read evidence metadata {metadata}: {exc}")
        else:
            expected = build_evidence_metadata(observation)
            if actual != expected:
                errors.append(
                    "evidence metadata does not match the allowlisted observation facts "
                    "(or contains unexpected/secret fields)"
                )
    else:
        errors.append(f"evidence metadata is missing: {metadata}")
    return errors


def evaluate(
    observation: Any,
    config: dict[str, Any],
    *,
    reviewed_sha: str,
    old_version: str = OLD_VERSION,
    new_version: str = NEW_VERSION,
    mode: str = MODE_HISTORICAL,
) -> tuple[list[str], list[str], list[str]]:
    """Return (errors, facts, notes) for one overlay observation."""
    errors: list[str] = []
    facts: list[str] = []
    notes: list[str] = []
    obs = _mapping(observation, "observation", errors)
    product_name = config.get("productName")
    if mode not in MODES:
        errors.append(f"overlay mode {mode!r} is not one of {list(MODES)}")
    if mode == MODE_PREFERENCES_KEY:
        if obs.get("mode") != MODE_PREFERENCES_KEY:
            errors.append(
                f"observation.mode {obs.get('mode')!r} is not {MODE_PREFERENCES_KEY!r}; "
                "a historical observation cannot pass the branch experiment"
            )
    elif obs.get("mode") not in (None, MODE_HISTORICAL):
        errors.append(
            f"observation.mode {obs.get('mode')!r} is not historical/default; a branch "
            "observation cannot pass historical mode"
        )

    aborted = obs.get("aborted")
    if isinstance(aborted, str) and aborted:
        errors.append(f"trial aborted before a complete observation: {aborted}")
        return errors, facts, notes

    if obs.get("schema") != SCHEMA:
        errors.append(f"observation.schema must be {SCHEMA!r}, got {obs.get('schema')!r}")
    if obs.get("synthetic") is not True:
        errors.append("observation must be marked as a synthetic witness")
    if obs.get("runtime_app_launched") is not True:
        errors.append("this overlay trial must launch the installed ordinary window")

    target = obs.get("target")
    arch = arch_for_target(target)
    if arch is None:
        errors.append(f"observation.target {target!r} is not windows-x64 or windows-arm64")
    operating_system = _mapping(obs.get("os"), "observation.os", errors)
    machine = operating_system.get("machine")
    if arch is not None:
        allowed = {"x64": {"AMD64", "x86_64"}, "arm64": {"ARM64", "arm64"}}[arch]
        if machine not in allowed:
            errors.append(
                f"observation.os.machine {machine!r} does not match target {target!r} "
                f"(expected one of {sorted(allowed)})"
            )

    build = obs.get("build")
    build_errors_list = build_errors(
        build, target, old_version, new_version, reviewed_sha=reviewed_sha, mode=mode
    )
    errors.extend(build_errors_list)
    build_entry = build if isinstance(build, dict) else {}
    old_side = build_entry.get("old") if isinstance(build_entry.get("old"), dict) else {}
    new_side = build_entry.get("new") if isinstance(build_entry.get("new"), dict) else {}

    known_folder = _mapping(obs.get("known_folder"), "observation.known_folder", errors)
    if str(known_folder.get("folder_id", "")).upper() != base.FOLDERID_LOCAL_APPDATA:
        errors.append(
            f"known_folder.folder_id {known_folder.get('folder_id')!r} is not "
            f"FOLDERID_LocalAppData {base.FOLDERID_LOCAL_APPDATA}"
        )
    try:
        known = base.parse_windows_path(known_folder.get("path"), "known_folder.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        known = None

    env_raw = obs.get("env_local_appdata")
    if isinstance(env_raw, str) and env_raw:
        try:
            env_path = base.parse_windows_path(env_raw, "env_local_appdata")
        except base.ContractError as exc:
            notes.append(f"observed LOCALAPPDATA was ignored and not used: {exc}")
        else:
            if known is not None and base.same_path(env_path, known):
                facts.append(f"environment LOCALAPPDATA matched the native known folder: {known}")
            else:
                notes.append(
                    "observed environment LOCALAPPDATA differs from the native "
                    "FOLDERID_LocalAppData; every expectation uses the native path"
                )
    else:
        notes.append("observed LOCALAPPDATA was absent or empty and was not used")

    default_root: base.WinPath | None = None
    data_root_expected: base.WinPath | None = None
    if known is not None and isinstance(product_name, str) and product_name:
        default_root, data_root_expected = base.derive_roots(known, product_name)
        if base.paths_overlap(default_root, data_root_expected):
            errors.append(
                f"the derived default install root {default_root} overlaps the derived "
                f"data root {data_root_expected}"
            )

    data_root = _mapping(obs.get("data_root"), "observation.data_root", errors)
    try:
        observed_data_root = base.parse_windows_path(data_root.get("path"), "data_root.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        observed_data_root = None
    else:
        if data_root_expected is not None and not base.same_path(
            observed_data_root, data_root_expected
        ):
            errors.append(
                f"data root {observed_data_root} is not the native known-folder path "
                f"{data_root_expected}"
            )
        if data_root.get("existed_before") is not False:
            errors.append("data_root.existed_before must be false before the trial creates it")

    preconditions = _mapping(obs.get("preconditions"), "observation.preconditions", errors)
    for name in REQUIRED_PRECONDITIONS:
        if preconditions.get(name) is not True:
            errors.append(f"precondition {name!r} was not true; the trial touched unproven state")

    native_data_root = data_root_expected if data_root_expected is not None else observed_data_root
    expected_settings_path = (
        base.join_windows(native_data_root, SETTINGS_FILE_NAME)
        if native_data_root is not None
        else None
    )
    settings = _mapping(obs.get("settings"), "observation.settings", errors)
    try:
        settings_path = base.parse_windows_path(settings.get("path"), "settings.path")
    except base.ContractError as exc:
        errors.append(str(exc))
        settings_path = None
    else:
        if settings_path.name.casefold() != SETTINGS_FILE_NAME.casefold():
            errors.append(f"settings.path must end with {SETTINGS_FILE_NAME!r}")
        if expected_settings_path is not None and not base.same_path(
            settings_path, expected_settings_path
        ):
            errors.append(
                f"settings {settings_path} must be the exact native preferences path "
                f"{expected_settings_path} strictly inside the data root {native_data_root}"
            )
    if settings.get("synthetic") is not True:
        errors.append("settings.synthetic must be true; the file is not real user data")
    nonce = settings.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < 16:
        errors.append("settings.nonce must be a synthetic nonce of at least 16 characters")
    initial_sha256 = settings.get("initial_sha256")
    initial_bytes = settings.get("initial_bytes")
    if not base.is_sha256(initial_sha256):
        errors.append("settings.initial_sha256 is not a lowercase 64-hex digest")
    if not isinstance(initial_bytes, int) or initial_bytes <= 0:
        errors.append("settings.initial_bytes must be a positive integer")
    if mode == MODE_PREFERENCES_KEY:
        if settings.get("payload_kind") != ACTUAL_PREFERENCES_KIND:
            errors.append(
                f"settings.payload_kind {settings.get('payload_kind')!r} is not "
                f"{ACTUAL_PREFERENCES_KIND!r}; the branch experiment must seed the actual "
                "UTF-8 flat v1 preferences schema"
            )
        if settings.get("existed_before") is not False:
            errors.append(
                "settings.existed_before must be false; the actual preferences file is "
                "created only when absent"
            )
        expected_settings = _settings_expected(mode, nonce)
        if expected_settings is not None:
            expected_payload, expected_sha = expected_settings
            if initial_sha256 != expected_sha:
                errors.append(
                    f"settings.initial_sha256 {initial_sha256!r} is not the exact seeded "
                    f"actual-v1 payload digest {expected_sha!r}"
                )
            if initial_bytes != len(expected_payload):
                errors.append(
                    f"settings.initial_bytes {initial_bytes!r} is not the exact seeded "
                    f"actual-v1 payload length {len(expected_payload)}"
                )
        if settings.get("final_sha256") != initial_sha256:
            errors.append(
                f"settings.final_sha256 {settings.get('final_sha256')!r} is not the initial "
                f"digest {initial_sha256!r}"
            )
        if settings_path is not None:
            facts.append(f"seeded actual-v1 preferences path: {settings_path}")
        if base.is_sha256(initial_sha256):
            facts.append(f"seeded actual-v1 preferences initial sha256: {initial_sha256}")
    else:
        if settings_path is not None:
            facts.append(f"synthetic settings path: {settings_path}")
        if base.is_sha256(initial_sha256):
            facts.append(f"synthetic settings initial sha256: {initial_sha256}")

    steps = obs.get("steps")
    if not isinstance(steps, list):
        errors.append("observation.steps must be a list")
        steps = []
    observed_order = [step.get("name") for step in steps if isinstance(step, dict)]
    if observed_order != list(STEP_ORDER):
        errors.append(f"steps must be exactly {list(STEP_ORDER)} in order, got {observed_order!r}")
    by_name: dict[str, dict[str, Any]] = {}
    for step in steps:
        if isinstance(step, dict) and isinstance(step.get("name"), str):
            by_name[step["name"]] = step

    def check_settings(label: str, step: dict[str, Any]) -> None:
        snapshot = _mapping(step.get("settings"), f"{label}.settings", errors)
        if snapshot.get("exists") is not True:
            errors.append(f"{label}: the synthetic settings file is missing")
            return
        if snapshot.get("sha256") != initial_sha256:
            errors.append(
                f"{label}: synthetic settings digest changed "
                f"({snapshot.get('sha256')!r} != {initial_sha256!r})"
            )
        if snapshot.get("bytes") != initial_bytes:
            errors.append(
                f"{label}: synthetic settings byte count changed "
                f"({snapshot.get('bytes')!r} != {initial_bytes!r})"
            )

    install_expectations = {
        "old_install": ("old", old_version),
        "new_overlay": ("new", new_version),
    }
    previous_root: base.WinPath | None = None
    old_root: base.WinPath | None = None
    for name in STEP_ORDER:
        step = by_name.get(name)
        if step is None:
            errors.append(f"missing step {name!r}")
            continue
        if name in install_expectations:
            side_key, version = install_expectations[name]
            side = old_side if side_key == "old" else new_side
            expected_args = ["/S", "/NS"]
            if step.get("args") != expected_args:
                errors.append(
                    f"{name}: expected silent install arguments {expected_args!r}, got "
                    f"{step.get('args')!r} (/R, /D=, and a running app are never allowed)"
                )
            if step.get("exit_code") != 0:
                errors.append(f"{name}: installer exit code is {step.get('exit_code')!r}, expected 0")
            if step.get("error"):
                errors.append(f"{name}: installer error: {step.get('error')!r}")
            registry = step.get("registry")
            root, view = base._registry_root(name, registry, version, errors)
            observed_raw = step.get("observed_install_root")
            observed_root: base.WinPath | None = None
            if observed_raw is not None:
                try:
                    observed_root = base.parse_windows_path(
                        observed_raw, f"{name}.observed_install_root"
                    )
                except base.ContractError as exc:
                    errors.append(str(exc))
            actual = observed_root or root
            if actual is None:
                errors.append(f"{name}: no actual install root was observed")
            else:
                if default_root is not None and not base.same_path(actual, default_root):
                    errors.append(
                        f"{name}: install root {actual} is not the native default "
                        f"{default_root}"
                    )
                if data_root_expected is not None and base.paths_overlap(
                    actual, data_root_expected
                ):
                    errors.append(
                        f"{name}: install root {actual} overlaps the data root "
                        f"{data_root_expected}"
                    )
                if name == "old_install":
                    old_root = actual
                elif old_root is not None and not base.same_path(actual, old_root):
                    errors.append(
                        f"{name}: the same-path overlay landed at {actual}, not the old "
                        f"install root {old_root}"
                    )
                previous_root = actual
            if view is not None and step.get("observed_registry_view") not in (None, view):
                errors.append(
                    f"{name}: recorded registry view {step.get('observed_registry_view')!r} "
                    f"is not the view that held InstallLocation {view!r}"
                )
            files = _mapping(step.get("install_files"), f"{name}.install_files", errors)
            staged = side.get("staged_binary") if isinstance(side.get("staged_binary"), dict) else {}
            if files.get("root_exists") is not True:
                errors.append(f"{name}: the selected install root does not exist")
            if files.get("app_exe_exists") is not True:
                errors.append(f"{name}: alloto-desktop.exe is missing from the install root")
            if files.get("app_exe_sha256") != staged.get("sha256"):
                errors.append(
                    f"{name}: installed alloto-desktop.exe digest "
                    f"{files.get('app_exe_sha256')!r} is not the {side_key} staged digest "
                    f"{staged.get('sha256')!r}"
                )
            if files.get("app_exe_pe_machine") != arch:
                errors.append(
                    f"{name}: installed alloto-desktop.exe PE architecture "
                    f"{files.get('app_exe_pe_machine')!r} does not match {arch!r}"
                )
            check_settings(name, step)
            facts.append(
                f"{name}: installer exit {step.get('exit_code')}; version {version}; "
                f"install root {actual}; settings "
                f"{'unchanged' if (step.get('settings') or {}).get('sha256') == initial_sha256 else 'changed'}"
            )
        else:  # old_launch / new_launch
            side = old_side if name == "old_launch" else new_side
            root = old_root if name == "old_launch" else previous_root
            _launch_errors(
                step.get("launch"),
                name,
                side,
                arch,
                root,
                errors,
                require_capture=(mode == MODE_PREFERENCES_KEY and name == "new_launch"),
                forbid_capture=(mode == MODE_PREFERENCES_KEY and name == "old_launch"),
            )
            check_settings(name, step)
            launch = step.get("launch") if isinstance(step.get("launch"), dict) else {}
            window = launch.get("visible_window") if isinstance(launch.get("visible_window"), dict) else {}
            facts.append(
                f"{name}: ordinary pid {launch.get('pid')}; visible window "
                f"{window.get('title')!r} hwnd {window.get('hwnd')}; executable "
                f"{launch.get('exe_sha256')}; settings "
                f"{'unchanged' if (step.get('settings') or {}).get('sha256') == initial_sha256 else 'changed'}"
            )
            if mode == MODE_PREFERENCES_KEY and name == "new_launch":
                capture = (
                    launch.get("window_capture")
                    if isinstance(launch.get("window_capture"), dict)
                    else {}
                )
                facts.append(
                    f"new_launch: single live PID-owned HWND crop {capture.get('filename')} "
                    f"sha256 {capture.get('png_sha256')} ({capture.get('width')}x"
                    f"{capture.get('height')}); post-stop digest unchanged; human visual "
                    "review pending, language not claimed"
                )

    if mode == MODE_PREFERENCES_KEY:
        _credential_errors(obs.get("credential"), target, arch, reviewed_sha, errors)
        credential = obs.get("credential") if isinstance(obs.get("credential"), dict) else {}
        helper = credential.get("helper") if isinstance(credential.get("helper"), dict) else {}
        commands = credential.get("commands") if isinstance(credential.get("commands"), list) else []
        facts.append(
            f"credential fixture: fixed target {credential.get('target')}; helper "
            f"{helper.get('filename')} sha256 {helper.get('sha256')} pe {helper.get('pe_machine')} "
            f"from exact trial commit {helper.get('source_sha')}"
        )
        for expected in CREDENTIAL_COMMANDS:
            match = next(
                (
                    item
                    for item in commands
                    if isinstance(item, dict) and item.get("name") == expected["name"]
                ),
                {},
            )
            facts.append(
                f"credential {match.get('name')}: command {match.get('command')} "
                f"phase {match.get('phase')} outcome {match.get('outcome')} exit "
                f"{match.get('exit_code')}"
            )

    if default_root is not None and data_root_expected is not None:
        facts.insert(0, f"native expected default install root: {default_root}")
        facts.insert(1, f"native expected private data root: {data_root_expected}")
    if known is not None:
        facts.insert(0, f"native FOLDERID_LocalAppData: {known}")
    if not build_errors_list:
        facts.append(f"overlay mode: {mode}")
        facts.append(f"reviewed dispatch SHA: {reviewed_sha}")
        if mode == MODE_PREFERENCES_KEY:
            facts.append(
                f"pinned reviewed main archive source for both installer snapshots: "
                f"{PREFERENCES_KEY_SOURCE_REF}"
            )
        facts.append(
            f"two reviewed builds: old {old_version} @ {old_side.get('ref')} and new "
            f"{new_version} @ {new_side.get('ref')}"
        )
        facts.append(
            "old installer sha256 "
            f"{old_side.get('installer', {}).get('sha256')}; new installer sha256 "
            f"{new_side.get('installer', {}).get('sha256')}"
        )
        facts.append(
            f"both staged executables matched target architecture {arch} and the "
            "witnessed external-compiler rebuild"
        )
    for label, side in (("old", old_side), ("new", new_side)):
        facts.extend(plugin_digest_lines(label, side))
    if mode == MODE_PREFERENCES_KEY:
        notes.append(
            "The seeded file uses the actual UTF-8 flat v1 preferences schema and its "
            "exact digest was unchanged across every recorded step. This is file "
            "survival, not a Settings UI edit/click claim."
        )
        notes.append(
            "The new-window PNG is a live, PID-owned HWND crop kept for later human "
            "visual review. Language is not marked from launch, file hash, or screenshot "
            "digest alone, and no OCR/Vision verdict is claimed."
        )
        notes.append(
            "The runner-only credential helper exercised only the fixed Alloto target "
            "with a synthetic fixture; no UI Key recovery, read/write, or real key is "
            "claimed."
        )
    else:
        notes.append(
            "The synthetic settings file is the planned native Windows data-layout file, "
            "not app-level settings. Neither build has an ordinary Windows preferences "
            "provider, so only byte/digest survival is reported."
        )
    return errors, facts, notes


def render_summary(
    target: Any,
    facts: list[str],
    notes: list[str],
    errors: list[str],
    mode: str = MODE_HISTORICAL,
) -> str:
    title = (
        "### Windows preferences/key overlay branch experiment: "
        if mode == MODE_PREFERENCES_KEY
        else "### Windows native two-version overlay trial: "
    )
    lines = [
        f"{title}{target}",
        "",
        "#### Observed facts (this hosted run only)",
        "",
    ]
    lines += [f"- {fact}" for fact in facts] or ["- No fact was recorded."]
    if notes:
        lines += ["", "#### Notes", ""]
        lines += [f"- {note}" for note in notes]
    lines += ["", f"#### Verdict: {'PASS' if not errors else 'FAIL'}", ""]
    if errors:
        lines += [f"- FAIL: {error}" for error in errors]
    elif mode == MODE_PREFERENCES_KEY:
        lines += [
            "- The branch experiment contract matched for this target: both installer "
            "snapshots came from the pinned reviewed main source stamped 0.1.0/0.1.1; "
            "the seeded actual-v1 preferences file digest was unchanged at every step; "
            "the fixed-target synthetic credential lifecycle (preflight missing, seed, "
            "read-old before and after overlay, replace, remove, exact-fixture cleanup) "
            "passed; the new ordinary window's single live PID-owned HWND crop has an "
            "unchanged digest. Language remains pending human visual review and is not "
            "marked here; UI Key recovery/read/write is not claimed."
        ]
    else:
        lines += [
            "- A real old install, its ordinary visible window, a same-path new NSIS "
            "overlay, the new registered version/path and executable digest, the new "
            "ordinary visible window, and the synthetic file survival all matched the "
            "contract."
        ]
    lines += ["", "#### Not claimed / pending", ""]
    pending = PENDING_PREFERENCES_KEY if mode == MODE_PREFERENCES_KEY else PENDING
    lines += [f"- {item}" for item in pending]
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate a Windows two-version overlay observation. Pure and offline; "
            "it never installs, launches, downloads, signs, uploads, or publishes."
        )
    )
    action = parser.add_mutually_exclusive_group(required=True)
    action.add_argument("--observation", type=Path)
    action.add_argument(
        "--bind-dispatch",
        action="store_true",
        help="only verify the reviewed SHA, runner identity and checked-out HEAD",
    )
    parser.add_argument(
        "--mode",
        choices=MODES,
        default=MODE_HISTORICAL,
        help="historical/default main mode or the isolated branch experiment",
    )
    parser.add_argument("--reviewed-sha", required=True)
    parser.add_argument("--github-summary", type=Path)
    parser.add_argument(
        "--evidence-dir",
        type=Path,
        help="branch experiment evidence directory with exactly one PNG and evidence.json",
    )
    parser.add_argument("--old-version", default=OLD_VERSION)
    parser.add_argument("--new-version", default=NEW_VERSION)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    binding = dispatch_binding_errors(
        args.reviewed_sha, os.environ, head=git_head(REPO_ROOT), mode=args.mode
    )
    if binding:
        for error in binding:
            print(f"FAIL  {error}", file=sys.stderr)
        return 1
    if args.bind_dispatch:
        print(
            f"ok    reviewed dispatch {args.reviewed_sha} on "
            f"{os.environ.get('GITHUB_REPOSITORY')}@{os.environ.get('GITHUB_REF')} "
            f"mode={args.mode}"
        )
        return 0
    try:
        observation = json.loads(args.observation.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL  cannot read the observation {args.observation}: {exc}", file=sys.stderr)
        return 1
    config = base.load_config(WINDOWS_CONFIG, WORKSPACE_MANIFEST)
    errors, facts, notes = evaluate(
        observation,
        config,
        reviewed_sha=args.reviewed_sha,
        old_version=args.old_version,
        new_version=args.new_version,
        mode=args.mode,
    )
    if args.mode == MODE_PREFERENCES_KEY:
        if args.evidence_dir is None:
            errors.append(
                "the branch experiment verdict requires --evidence-dir to re-hash the "
                "single captured PNG and verify sanitized evidence metadata"
            )
        else:
            errors.extend(verify_evidence_dir(args.evidence_dir, observation))
    elif args.evidence_dir is not None:
        errors.extend(verify_evidence_dir(args.evidence_dir, observation))
    summary = render_summary(observation.get("target"), facts, notes, errors, args.mode)
    print(summary)
    if args.github_summary is not None:
        with args.github_summary.open("a", encoding="utf-8") as stream:
            stream.write(summary + "\n")
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
