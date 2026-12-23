#!/usr/bin/env python3
"""Pure contract and independent verdict for the Windows installed-key trial.

This module is host-agnostic and imports no Windows-only module. It holds the
pinned identities, the typed preferences payloads, the build-manifest checks,
the dispatch binding, and the automated setup/control verdict for the manual
hosted lane.

The trial answers one narrow question on a fresh GitHub-hosted ``windows-2022``
runner, using the registered ``desktop-packaging-prototype`` workflow
dispatched from ``desktop-verify/windows-installed-key-startup``:

    When the installed default product package is built from the exact product
    archive commit (separate from the reviewed harness commit), installed with
    the proven guarded silent installer, and launched as an ordinary
    zero-argument window, does the automated setup succeed and capture exactly
    one verified foreground, unobstructed cropped app-client PNG for each of
    the five scenarios for a human to inspect?

The automated verdict checks setup, controls, cleanup, and evidence provenance
only. It never interprets pixels, thresholds, or OCR and never judges the Key
state. The summary always records the human-review-pending state
(``待人工目视，未判定 Key 状态``) with the expected state for each scenario.
The reviewed harness SHA is the dispatched commit (``GITHUB_SHA``, equal to the
checked-out HEAD). The product archive SHA is the pinned exact base commit and
is never replaced by the harness commit. No key value or image bytes are
recorded in the observation; only the five evidence PNG files and their
provenance digests are kept in the confined run directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as base  # noqa: E402
import installed_key_visual as visual  # noqa: E402
import run_native_trial as trial  # noqa: E402

REPO_ROOT = Path(__file__).absolute().parents[4]
SCHEMA = "alloto.windows-installed-key-startup.observation.v2"
BUILD_SCHEMA = "alloto.windows-installed-key-startup.build.v1"

# The exact product/base commit archived for the package. It is intentionally
# separate from the reviewed harness SHA (the dispatched branch HEAD).
PRODUCT_ARCHIVE_SHA = "06e2ef2a7cd1471b9d6ea1e8247ae56325c0a6d08361bf062965cfa30b4c6447"

TRUSTED_REPOSITORY = "alloto-ai/alloto-desktop"
HARNESS_BRANCH_REF = "refs/heads/desktop-verify/windows-installed-key-startup"
WORKFLOW_NAME = "desktop-packaging-prototype"
WORKFLOW_FILE = ".github/workflows/desktop-packaging-prototype.yml"
WORKFLOW_REF = (
    "alloto-ai/alloto-desktop/.github/workflows/desktop-packaging-prototype.yml"
    "@refs/heads/desktop-verify/windows-installed-key-startup"
)
FULL_COMMIT_RE = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")

TARGET = "windows-x64"
RUNNER_OS = "windows-2022"
RUST_TARGET = "x86_64-pc-windows-msvc"
ARCH = "x64"
PINNED_PACKAGER_VERSION = base.PINNED_PACKAGER_VERSION
PINNED_TOOL_VERSION = base.PINNED_TOOL_VERSION

ORDINARY_WINDOW_TITLE = "Alloto Desktop"
PROBE_WINDOW_TITLE = "Alloto Desktop — D0 probe"
DESKTOP_EXECUTABLE_NAME = "alloto-desktop.exe"
CREDENTIAL_TARGET = "ai.alloto.desktop/api-key"

FIXTURE_EXAMPLE = "windows_installed_key_fixture"
FIXTURE_FEATURE = "windows-installed-key-fixture"
FIXTURE_EXE_NAME = "windows_installed_key_fixture.exe"
SYNTHETIC_KEY_PREFIX = "alloto-synthetic-windows-installed-key-startup-a-"

DATA_ROOT_PARTS = ("AllotoData", "desktop")
PREFERENCES_FILE_NAME = "preferences"

LANGUAGE = "english"
SAFE_FLAGS = {"sync_new_models": False, "auto_update": False}

WITNESS_MECHANISM = "gdi-bitblt-visible-client-png"
READINESS_SETTLE_SECONDS = 3.0
READINESS_ATTEMPT_INTERVAL = 0.7
CAPTURE_ATTEMPTS_MIN = 1
CAPTURE_ATTEMPTS_MAX = 24
EVIDENCE_MAX_BYTES = 32 * 1024 * 1024
HUMAN_KEY_STATE = "待人工目视，未判定 Key 状态"
# ASCII console token for the same pending state. The Chinese state text is
# written only to the explicitly UTF-8 step summary, never to stdout, so a
# redirected non-UTF-8 Windows console stream cannot raise UnicodeEncodeError.
KEY_STATE_MACHINE = "human_review_pending"

# Scenario order: the absent-entry control runs before A is seeded; the loaded
# and opt-out/locked controls run with A present; cleanup deletes only A.
# ``expect`` and ``expect_label`` are the expected states for the human
# reviewer only; the automated verdict never judges the Key state.
SCENARIOS: tuple[dict[str, Any], ...] = (
    {
        "name": "absent_entry",
        "remember": "on",
        "exclusive_lock": False,
        "credential": "missing",
        "expect": "blank",
        "expect_label": "blank placeholder (no key loaded)",
    },
    {
        "name": "remember_on",
        "remember": "on",
        "exclusive_lock": False,
        "credential": "seeded_a",
        "expect": "loaded",
        "expect_label": "masked loaded state (eight-dot mask, loaded border)",
    },
    {
        "name": "remember_unset",
        "remember": "unset",
        "exclusive_lock": False,
        "credential": "seeded_a",
        "expect": "loaded",
        "expect_label": "masked loaded state (eight-dot mask, loaded border)",
    },
    {
        "name": "explicit_off",
        "remember": "off",
        "exclusive_lock": False,
        "credential": "seeded_a",
        "expect": "blank",
        "expect_label": "blank placeholder (no key loaded)",
    },
    {
        "name": "locked_prefs",
        "remember": "on",
        "exclusive_lock": True,
        "credential": "seeded_a",
        "expect": "blank",
        "expect_label": "blank placeholder (no key loaded)",
    },
)
SCENARIO_NAMES = tuple(scenario["name"] for scenario in SCENARIOS)
EVIDENCE_FILE_NAMES = tuple(f"{name}.png" for name in SCENARIO_NAMES)
REQUIRED_PRECONDITIONS = (
    "data_parent_absent",
    "default_install_root_absent",
    "alloto_location_key_absent",
    "alloto_uninstall_key_absent",
    "start_menu_destinations_absent",
    "install_paths_not_redirected",
    "no_matching_alloto_process",
)

# Exact stdout lines emitted by the fixture-only Rust example on exit 0.
HELPER_OUTCOMES: dict[str, dict[str, str]] = {
    "preflight": {"preflight=missing": "missing"},
    "seed": {"seed=stored-and-verified": "stored-and-verified"},
    "verify-a": {"verify-a=match": "match"},
    "delete-if-a": {
        "delete-if-a=removed-and-missing": "removed-and-missing",
        "delete-if-a=already-missing": "already-missing",
    },
}
HELPER_STDERR_RE = re.compile(
    r"^(?:refused=(?:usage|unsupported-platform|not-approved-hosted-windows-lane|"
    r"invalid-run-id|invalid-run-attempt)|preflight=(?:present)|seed=(?:expected-missing|"
    r"verify-missing|verify-mismatch)|verify-a=(?:missing|mismatch)|delete-if-a=(?:not-a|"
    r"not-removed|verify-present)|credential_error=(?:InvalidKey\.(?:Empty|"
    r"ControlCharacter|TooLong)|InvalidStoredValue|AccessDenied|InteractionRequired|"
    r"Unavailable|WriteNotConfirmed|Platform))$"
)

# Strings that must never appear in the observation or build manifest: key
# values, image bytes, or screenshot artefacts. The observation may name the
# five exact evidence PNG files only in their validated provenance records.
FORBIDDEN_OBSERVATION_MARKERS = (
    SYNTHETIC_KEY_PREFIX,
    "iVBORw0KGgo",
    "image_bytes",
    "image_base64",
    "bgra",
    "screenshot",
    "base64",
)
FORBIDDEN_BUILD_MARKERS = FORBIDDEN_OBSERVATION_MARKERS + (".png", "png_")


class InstalledKeyContractError(ValueError):
    """A manifest, observation, or dispatch binding violates the contract."""


def evidence_file_name(scenario_name: str) -> str:
    if scenario_name not in SCENARIO_NAMES:
        raise InstalledKeyContractError(f"unknown scenario name: {scenario_name!r}")
    return f"{scenario_name}.png"


def is_full_commit(value: Any) -> bool:
    return isinstance(value, str) and FULL_COMMIT_RE.fullmatch(value) is not None


def git_head(repo_root: Path) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    head = result.stdout.strip()
    return head if result.returncode == 0 and is_full_commit(head) else None


def git_status_clean(repo_root: Path) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0 and result.stdout == ""


def git_is_ancestor(repo_root: Path, ancestor: str, descendant: str) -> bool:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "merge-base", "--is-ancestor", ancestor, descendant],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0


def git_resolve_commit(repo_root: Path, ref: str) -> str | None:
    result = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--verify", f"{ref}^{{commit}}"],
        capture_output=True,
        text=True,
        check=False,
    )
    resolved = result.stdout.strip()
    return resolved if result.returncode == 0 and is_full_commit(resolved) else None


def preferences_payload(remember: str) -> bytes:
    """Return the actual flat v1 preferences record with safe flags."""
    if remember not in ("on", "off", "unset"):
        raise InstalledKeyContractError(f"unknown remember mode: {remember!r}")
    lines = [
        "version = 1",
        f"language = {LANGUAGE}",
        f"sync_new_models = {'true' if SAFE_FLAGS['sync_new_models'] else 'false'}",
        f"auto_update = {'true' if SAFE_FLAGS['auto_update'] else 'false'}",
    ]
    if remember == "on":
        lines.append("remember_key = true")
    elif remember == "off":
        lines.append("remember_key = false")
    return ("\n".join(lines) + "\n").encode("utf-8")


def preferences_digest(remember: str) -> dict[str, Any]:
    payload = preferences_payload(remember)
    return {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}


def canonical_helper_outcome(command: str, stdout: str) -> str | None:
    expected = HELPER_OUTCOMES.get(command)
    if expected is None or not isinstance(stdout, str):
        return None
    lines = stdout.splitlines()
    if len(lines) != 1:
        return None
    return expected.get(lines[0])


def helper_stderr_is_typed(stderr: str) -> bool:
    lines = [line for line in stderr.splitlines() if line.strip()]
    return bool(lines) and all(HELPER_STDERR_RE.fullmatch(line.strip()) for line in lines)


def dispatch_binding_errors(
    reviewed_sha: Any,
    environ: dict[str, str],
    head: str | None = None,
    *,
    clean_tree: bool | None = None,
) -> list[str]:
    """Bind the reviewed harness SHA to the exact lane, workflow and HEAD."""
    if not is_full_commit(reviewed_sha):
        return [
            "reviewed harness SHA must be a full lowercase 40 or 64 character commit, "
            f"got {reviewed_sha!r}"
        ]
    errors: list[str] = []
    if environ.get("GITHUB_SHA") != reviewed_sha:
        errors.append(
            f"reviewed harness SHA {reviewed_sha!r} is not the runner GITHUB_SHA "
            f"{environ.get('GITHUB_SHA')!r}"
        )
    if environ.get("GITHUB_REPOSITORY") != TRUSTED_REPOSITORY:
        errors.append(
            f"GITHUB_REPOSITORY {environ.get('GITHUB_REPOSITORY')!r} is not "
            f"{TRUSTED_REPOSITORY!r}"
        )
    if environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch":
        errors.append(
            f"GITHUB_EVENT_NAME {environ.get('GITHUB_EVENT_NAME')!r} is not workflow_dispatch"
        )
    if environ.get("GITHUB_REF") != HARNESS_BRANCH_REF:
        errors.append(
            f"GITHUB_REF {environ.get('GITHUB_REF')!r} is not the exact verification "
            f"branch {HARNESS_BRANCH_REF!r}"
        )
    if environ.get("GITHUB_WORKFLOW") != WORKFLOW_NAME:
        errors.append(
            f"GITHUB_WORKFLOW {environ.get('GITHUB_WORKFLOW')!r} is not "
            f"{WORKFLOW_NAME!r}"
        )
    if environ.get("GITHUB_WORKFLOW_REF") != WORKFLOW_REF:
        errors.append(
            f"GITHUB_WORKFLOW_REF {environ.get('GITHUB_WORKFLOW_REF')!r} is not the "
            f"registered workflow on the exact verification branch {WORKFLOW_REF!r}"
        )
    for name, expected in (
        ("GITHUB_ACTIONS", "true"),
        ("RUNNER_ENVIRONMENT", "github-hosted"),
        ("RUNNER_OS", "Windows"),
        ("RUNNER_ARCH", "X64"),
    ):
        if environ.get(name) != expected:
            errors.append(f"{name} {environ.get(name)!r} is not {expected!r}")
    if not environ.get("RUNNER_TEMP"):
        errors.append("RUNNER_TEMP is required for trial scratch")
    if not is_full_commit(head):
        errors.append("cannot confirm the checked-out HEAD; refusing to claim a reviewed commit")
    elif head != reviewed_sha:
        errors.append(
            f"checked-out HEAD {head!r} is not the reviewed harness SHA {reviewed_sha!r}"
        )
    if clean_tree is not True:
        errors.append("the checked-out harness tree must be clean")
    if reviewed_sha == PRODUCT_ARCHIVE_SHA:
        errors.append(
            "the reviewed harness SHA must be separate from the exact product archive SHA"
        )
    return errors


def product_archive_binding_errors(repo_root: Path, reviewed_sha: Any) -> list[str]:
    """Verify the pinned product archive commit is present, exact and separate."""
    errors: list[str] = []
    resolved = git_resolve_commit(repo_root, PRODUCT_ARCHIVE_SHA)
    if resolved != PRODUCT_ARCHIVE_SHA:
        errors.append(
            f"pinned product archive commit {PRODUCT_ARCHIVE_SHA!r} did not resolve exactly "
            f"(got {resolved!r}); fetch the full history"
        )
    if not is_full_commit(reviewed_sha):
        errors.append("reviewed harness SHA is not a full commit")
    else:
        if reviewed_sha == PRODUCT_ARCHIVE_SHA:
            errors.append("reviewed harness SHA equals the product archive SHA")
        if resolved == PRODUCT_ARCHIVE_SHA and not git_is_ancestor(
            repo_root, PRODUCT_ARCHIVE_SHA, reviewed_sha
        ):
            errors.append(
                "the exact product archive commit is not an ancestor of the reviewed harness SHA"
            )
    return errors


def _mapping(value: Any, label: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{label}: expected an object")
        return {}
    return value


def _positive_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _forbidden_markers(
    value: Any,
    label: str,
    markers: tuple[str, ...] = FORBIDDEN_OBSERVATION_MARKERS,
) -> list[str]:
    try:
        text = json.dumps(value, sort_keys=True)
    except (TypeError, ValueError) as exc:
        return [f"{label}: cannot serialize for the no-value/no-image check: {exc}"]
    lowered = text.lower()
    return [
        f"{label}: contains forbidden marker {marker!r} (key value or image bytes)"
        for marker in markers
        if marker.lower() in lowered
    ]


def _unexpected_png_markers(value: Any) -> list[str]:
    """Allow a .png name only in each scenario's validated evidence.file field."""
    errors: list[str] = []

    def visit(node: Any, path: tuple[Any, ...]) -> None:
        if isinstance(node, dict):
            for key, child in node.items():
                if isinstance(key, str) and (
                    ".png" in key.lower()
                    or ("png_" in key.lower() and key not in ("png_width", "png_height"))
                ):
                    errors.append(
                        f"observation: contains unexpected PNG marker in key {key!r}"
                    )
                visit(child, path + (key,))
        elif isinstance(node, list):
            for index, child in enumerate(node):
                visit(child, path + (index,))
        elif isinstance(node, str):
            lowered = node.lower()
            if ".png" not in lowered and "png_" not in lowered:
                return
            allowed = (
                (
                    len(path) == 4
                    and path[0] == "scenarios"
                    and isinstance(path[1], int)
                    and path[2] == "witness"
                    and path[3] == "file"
                    and 0 <= path[1] < len(EVIDENCE_FILE_NAMES)
                    and node == EVIDENCE_FILE_NAMES[path[1]]
                )
                or (
                    len(path) == 3
                    and path[0] == "evidence"
                    and path[1] == "files"
                    and isinstance(path[2], int)
                    and 0 <= path[2] < len(EVIDENCE_FILE_NAMES)
                    and node == EVIDENCE_FILE_NAMES[path[2]]
                )
            )
            if not allowed:
                errors.append(
                    f"observation: contains unexpected PNG marker at {'.'.join(map(str, path))}"
                )

    visit(value, ())
    return errors


def build_errors(
    manifest: Any,
    *,
    reviewed_sha: str,
    config: dict[str, Any],
) -> list[str]:
    """Validate the build manifest that binds the product archive and helper."""
    errors: list[str] = []
    record = _mapping(manifest, "build", errors)
    if not record:
        return errors
    errors.extend(_forbidden_markers(record, "build", FORBIDDEN_BUILD_MARKERS))
    if record.get("schema") != BUILD_SCHEMA:
        errors.append(f"build.schema {record.get('schema')!r} is not {BUILD_SCHEMA!r}")
    if record.get("reviewed_sha") != reviewed_sha:
        errors.append(
            f"build.reviewed_sha {record.get('reviewed_sha')!r} is not {reviewed_sha!r}"
        )
    if record.get("installed") is not False or record.get("launched") is not False:
        errors.append("build manifest must record installed=false and launched=false")

    product = _mapping(record.get("product"), "build.product", errors)
    if product.get("archive_sha") != PRODUCT_ARCHIVE_SHA:
        errors.append(
            f"build.product.archive_sha {product.get('archive_sha')!r} is not the pinned "
            f"exact product archive SHA {PRODUCT_ARCHIVE_SHA!r}"
        )
    if product.get("resolved_commit") != PRODUCT_ARCHIVE_SHA:
        errors.append("build.product.resolved_commit does not equal the exact archive SHA")
    if product.get("is_ancestor_of_harness") is not True:
        errors.append("build.product.is_ancestor_of_harness must be true")
    if product.get("separate_from_harness") is not True:
        errors.append("build.product.separate_from_harness must be true")
    if reviewed_sha == PRODUCT_ARCHIVE_SHA:
        errors.append("the harness SHA and the product archive SHA are not separate")
    if product.get("package_script") != "scripts/release/package-windows.ps1":
        errors.append("build.product.package_script must be scripts/release/package-windows.ps1")
    if product.get("package_exit_code") != 0:
        errors.append("build.product.package_exit_code must be 0")
    if (
        product.get("rebuild_script")
        != "scripts/release/upgrade/windows-native/external_nsis.py"
    ):
        errors.append(
            "build.product.rebuild_script must be "
            "scripts/release/upgrade/windows-native/external_nsis.py"
        )
    if product.get("rebuild_exit_code") != 0:
        errors.append("build.product.rebuild_exit_code must be 0")
    version = config.get("version")
    if product.get("version") != version:
        errors.append(f"build.product.version {product.get('version')!r} is not {version!r}")
    expected_name = f"alloto-desktop_{version}_{ARCH}-setup.exe"
    installer = _mapping(product.get("installer"), "build.product.installer", errors)
    if installer.get("name") != expected_name:
        errors.append(
            f"build.product.installer.name {installer.get('name')!r} is not {expected_name!r}"
        )
    if not base.is_sha256(installer.get("sha256")):
        errors.append("build.product.installer.sha256 is not a lowercase 64-hex digest")
    if not _positive_int(installer.get("bytes")):
        errors.append("build.product.installer.bytes must be a positive integer")
    staged = _mapping(product.get("staged_binary"), "build.product.staged_binary", errors)
    if not base.is_sha256(staged.get("sha256")):
        errors.append("build.product.staged_binary.sha256 is not a lowercase 64-hex digest")
    if staged.get("pe_machine") != ARCH:
        errors.append(f"build.product.staged_binary.pe_machine is not {ARCH!r}")
    if not base.is_sha256(product.get("crate_archive_sha256")):
        errors.append("build.product.crate_archive_sha256 is not a lowercase 64-hex digest")
    if not base.is_sha256(product.get("template_sha256")):
        errors.append("build.product.template_sha256 is not a lowercase 64-hex digest")
    if product.get("installer_sha256") != installer.get("sha256"):
        errors.append("build.product.installer_sha256 must match the installer digest")

    helper = _mapping(record.get("helper"), "build.helper", errors)
    if helper.get("example") != FIXTURE_EXAMPLE:
        errors.append(f"build.helper.example is not {FIXTURE_EXAMPLE!r}")
    if helper.get("feature") != FIXTURE_FEATURE:
        errors.append(f"build.helper.feature is not {FIXTURE_FEATURE!r}")
    if helper.get("source_sha") != reviewed_sha:
        errors.append(
            f"build.helper.source_sha {helper.get('source_sha')!r} is not the reviewed "
            f"harness SHA {reviewed_sha!r}"
        )
    if helper.get("pe_machine") != ARCH:
        errors.append(f"build.helper.pe_machine is not {ARCH!r}")
    if not base.is_sha256(helper.get("sha256")):
        errors.append("build.helper.sha256 is not a lowercase 64-hex digest")
    path = helper.get("path")
    if not isinstance(path, str) or not path.replace("\\", "/").endswith(
        f"/{FIXTURE_EXE_NAME}"
    ):
        errors.append(f"build.helper.path does not end with /{FIXTURE_EXE_NAME}")
    if not isinstance(helper.get("crate_name"), str) or not helper.get("crate_name"):
        errors.append("build.helper.crate_name must name the fixture crate")

    tool = _mapping(record.get("tool"), "build.tool", errors)
    if tool.get("version") != PINNED_TOOL_VERSION:
        errors.append(
            f"build.tool.version {tool.get('version')!r} is not {PINNED_TOOL_VERSION!r}"
        )
    return errors


def _int_value(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _evidence_record_errors(
    witness: Any,
    scenario: dict[str, Any],
    launch_pid: Any,
    launch_hwnd: Any,
    label: str,
) -> list[str]:
    """Validate capture provenance only; never interpret pixels or Key state."""
    errors: list[str] = []
    record = _mapping(witness, label, errors)
    if not record:
        return errors
    if record.get("captured") is not True:
        errors.append(
            f"{label}: visible evidence is unproven ({record.get('reason')!r}); "
            "missing capture or occlusion never passes"
        )
    if record.get("captured_before_stop") is not True:
        errors.append(f"{label}: capture was not recorded before the exact-PID stop")
    if record.get("mechanism") != WITNESS_MECHANISM:
        errors.append(f"{label}: mechanism {record.get('mechanism')!r} is not {WITNESS_MECHANISM!r}")
    if record.get("pid") != launch_pid or record.get("hwnd") != launch_hwnd:
        errors.append(f"{label}: capture is not bound to the launched PID and HWND")
    if record.get("title") != ORDINARY_WINDOW_TITLE:
        errors.append(f"{label}: capture window title is not {ORDINARY_WINDOW_TITLE!r}")
    if record.get("foreground") is not True:
        errors.append(f"{label}: capture was not verified as the foreground window")
    if record.get("covered") is not False:
        errors.append(f"{label}: capture was not verified as unobstructed")
    attempts = record.get("attempts")
    if not _positive_int(attempts) or not (
        CAPTURE_ATTEMPTS_MIN <= attempts <= CAPTURE_ATTEMPTS_MAX
    ):
        errors.append(f"{label}: capture attempts must be in 1..{CAPTURE_ATTEMPTS_MAX}")
    if record.get("settle_seconds") != READINESS_SETTLE_SECONDS:
        errors.append(
            f"{label}: readiness settle wait {record.get('settle_seconds')!r} is not "
            f"{READINESS_SETTLE_SECONDS}"
        )
    if record.get("attempt_interval_seconds") != READINESS_ATTEMPT_INTERVAL:
        errors.append(
            f"{label}: readiness retry interval {record.get('attempt_interval_seconds')!r} "
            f"is not {READINESS_ATTEMPT_INTERVAL}"
        )
    history = record.get("attempt_results")
    if not isinstance(history, list) or not history:
        errors.append(f"{label}: attempt_results must be a non-empty list")
    else:
        if any(
            not isinstance(item, str)
            or len(item) > 80
            or re.fullmatch(r"[A-Za-z0-9_]+(?::[A-Za-z0-9_]+)?", item) is None
            for item in history
        ):
            errors.append(f"{label}: attempt_results contains an unknown result token")
        if history[-1] != "captured":
            errors.append(f"{label}: the final capture attempt did not record captured")
        if isinstance(attempts, int) and not isinstance(attempts, bool) and len(history) != attempts:
            errors.append(f"{label}: attempt_results length does not match attempts")
    width = record.get("width")
    height = record.get("height")
    if not _positive_int(width) or not _positive_int(height):
        errors.append(f"{label}: captured client dimensions must be positive integers")
    if record.get("png_width") != width or record.get("png_height") != height:
        errors.append(f"{label}: PNG dimensions are not the captured client dimensions")
    scale = record.get("scale")
    if (
        not isinstance(scale, (int, float))
        or isinstance(scale, bool)
        or not (0.75 <= float(scale) <= 3.0)
    ):
        errors.append(f"{label}: capture scale must be in 0.75..3.0")
    if record.get("file") != evidence_file_name(scenario["name"]):
        errors.append(
            f"{label}: evidence file {record.get('file')!r} is not "
            f"{evidence_file_name(scenario['name'])!r}"
        )
    if not _positive_int(record.get("bytes")) or record.get("bytes", 0) > EVIDENCE_MAX_BYTES:
        errors.append(f"{label}: evidence byte count is missing or out of bounds")
    if not base.is_sha256(record.get("sha256")):
        errors.append(f"{label}: evidence sha256 is not a lowercase 64-hex digest")
    client = _mapping(record.get("client"), f"{label}.client", errors)
    visible = _mapping(record.get("visible_rect"), f"{label}.visible_rect", errors)
    geometry_ok = bool(client) and bool(visible)
    if client:
        for key in ("left", "top", "width", "height"):
            if not _int_value(client.get(key)):
                geometry_ok = False
                errors.append(f"{label}.client.{key} must be an integer")
    if visible:
        for key in ("left", "top", "right", "bottom"):
            if not _int_value(visible.get(key)):
                geometry_ok = False
                errors.append(f"{label}.visible_rect.{key} must be an integer")
    if geometry_ok:
        c_left = client["left"]
        c_top = client["top"]
        c_width = client["width"]
        c_height = client["height"]
        v_left = visible["left"]
        v_top = visible["top"]
        v_right = visible["right"]
        v_bottom = visible["bottom"]
        if c_width <= 0 or c_height <= 0:
            errors.append(f"{label}: client rectangle must be positive")
        if v_right - v_left != width or v_bottom - v_top != height:
            errors.append(f"{label}: visible rectangle is not the captured client crop")
        if (
            v_left < c_left
            or v_top < c_top
            or v_right > c_left + c_width
            or v_bottom > c_top + c_height
        ):
            errors.append(f"{label}: visible rectangle is outside the app client area")
    return errors


def _validate_evidence_file(
    path: Path,
    witness: Any,
    label: str,
    errors: list[str],
) -> None:
    try:
        info = os.lstat(path)
    except OSError as exc:
        errors.append(f"{label}: evidence file is missing or unreadable: {exc}")
        return
    if trial._is_redirected(info) or not stat.S_ISREG(info.st_mode):
        errors.append(f"{label}: evidence file is not a regular non-redirected file")
        return
    if info.st_size <= 0 or info.st_size > EVIDENCE_MAX_BYTES:
        errors.append(f"{label}: evidence file size is empty or out of bounds")
        return
    try:
        data = path.read_bytes()
    except OSError as exc:
        errors.append(f"{label}: evidence file could not be read: {exc}")
        return
    record = witness if isinstance(witness, dict) else {}
    if len(data) != record.get("bytes"):
        errors.append(f"{label}: evidence file byte count does not match the observation")
    if hashlib.sha256(data).hexdigest() != record.get("sha256"):
        errors.append(f"{label}: evidence file sha256 does not match the observation")
    dimensions = visual.png_dimensions(data)
    if dimensions is None:
        errors.append(f"{label}: evidence file is not a readable PNG")
        return
    width, height = dimensions
    if width <= 0 or height <= 0:
        errors.append(f"{label}: PNG dimensions must be positive")
    if (width, height) != (record.get("width"), record.get("height")):
        errors.append(f"{label}: PNG dimensions do not match the captured client dimensions")


def _evidence_directory_errors(
    evidence_dir: Path | None,
    temp_root: Path | None,
    observation: Any,
    scenarios: list[Any],
    errors: list[str],
) -> None:
    if evidence_dir is None:
        errors.append("evidence directory is required to validate the five PNG files")
        return
    try:
        root, real_dir = trial.confined_scratch_path(
            Path(evidence_dir), temp_root or trial._observation_temp_root()
        )
    except Exception as exc:
        errors.append(f"evidence directory is not confined to the runner temp root: {exc}")
        return
    try:
        info = os.lstat(real_dir)
    except OSError as exc:
        errors.append(f"evidence directory is missing or unreadable: {exc}")
        return
    if trial._is_redirected(info) or not stat.S_ISDIR(info.st_mode):
        errors.append("evidence directory is not a regular non-redirected directory")
        return
    record = observation if isinstance(observation, dict) else {}
    evidence = record.get("evidence")
    if not isinstance(evidence, dict):
        errors.append("observation.evidence must be an object")
        evidence = {}
    recorded_dir = evidence.get("directory")
    if not isinstance(recorded_dir, str) or os.path.normcase(
        os.path.realpath(recorded_dir)
    ) != os.path.normcase(str(real_dir)):
        errors.append("observation.evidence.directory is not the validated evidence directory")
    if evidence.get("files") != list(EVIDENCE_FILE_NAMES):
        errors.append("observation.evidence.files is not the exact five evidence filenames")
    if evidence.get("human_review") != HUMAN_KEY_STATE:
        errors.append(
            f"observation.evidence.human_review must record {HUMAN_KEY_STATE!r}"
        )
    try:
        with os.scandir(real_dir) as iterator:
            entries = sorted(iterator, key=lambda entry: entry.name)
    except OSError as exc:
        errors.append(f"evidence directory could not be listed: {exc}")
        return
    names = [entry.name for entry in entries]
    if len(entries) != len(EVIDENCE_FILE_NAMES) or set(names) != set(EVIDENCE_FILE_NAMES):
        errors.append(
            f"evidence directory must contain exactly the five planned PNG files, got {names!r}"
        )
    for index, scenario in enumerate(SCENARIOS):
        entry = scenarios[index] if index < len(scenarios) and isinstance(scenarios[index], dict) else {}
        witness = entry.get("witness") if isinstance(entry, dict) else None
        expected_name = evidence_file_name(scenario["name"])
        if expected_name not in names:
            errors.append(f"scenario {scenario['name']}: evidence file {expected_name} is missing")
            continue
        _validate_evidence_file(
            real_dir / expected_name,
            witness,
            f"scenario {scenario['name']} evidence",
            errors,
        )
    return


def _credential_command(
    credential: dict[str, Any],
    phase: str,
    command: str,
    expected_outcome: str,
    errors: list[str],
) -> None:
    commands = credential.get("commands")
    if not isinstance(commands, list):
        errors.append("credential.commands must be a list")
        return
    matches = [entry for entry in commands if isinstance(entry, dict) and entry.get("phase") == phase]
    if len(matches) != 1:
        errors.append(f"credential.commands: expected exactly one {phase!r} record, found {len(matches)}")
        return
    entry = matches[0]
    if entry.get("command") != command:
        errors.append(f"credential {phase}: command {entry.get('command')!r} is not {command!r}")
    if entry.get("outcome") != expected_outcome:
        errors.append(
            f"credential {phase}: {command} outcome {entry.get('outcome')!r} "
            f"is not {expected_outcome!r}"
        )
    if entry.get("exit_code") != 0:
        errors.append(f"credential {phase}: helper did not exit 0")


def evaluate(
    observation: Any,
    config: dict[str, Any],
    *,
    reviewed_sha: str | None = None,
    evidence_dir: Path | None = None,
    temp_root: Path | None = None,
) -> tuple[list[str], dict[str, Any]]:
    """Return (errors, automated setup/control verdict) for one observation."""
    errors: list[str] = []
    record = _mapping(observation, "observation", errors)
    if not record:
        return errors, {
            "verdict": "FAIL",
            "key_state": HUMAN_KEY_STATE,
            "scenarios": [],
        }
    errors.extend(_forbidden_markers(record, "observation"))
    errors.extend(_unexpected_png_markers(record))
    if record.get("aborted") is not None:
        errors.append(f"observation aborted: {record.get('aborted')!r}")
    if record.get("schema") != SCHEMA:
        errors.append(f"observation.schema {record.get('schema')!r} is not {SCHEMA!r}")
    if record.get("synthetic") is not True:
        errors.append("observation.synthetic must be true")
    if record.get("target") != TARGET:
        errors.append(f"observation.target {record.get('target')!r} is not {TARGET!r}")
    if record.get("runner") != RUNNER_OS:
        errors.append(f"observation.runner {record.get('runner')!r} is not {RUNNER_OS!r}")

    harness = _mapping(record.get("harness"), "harness", errors)
    harness_sha = harness.get("reviewed_sha")
    if not is_full_commit(harness_sha):
        errors.append("harness.reviewed_sha must be a full lowercase commit")
    elif reviewed_sha is not None and harness_sha != reviewed_sha:
        errors.append(
            f"harness.reviewed_sha {harness_sha!r} is not the reviewed SHA {reviewed_sha!r}"
        )
    if harness.get("head") != harness_sha:
        errors.append("harness.head must equal harness.reviewed_sha")
    if harness.get("branch_ref") != HARNESS_BRANCH_REF:
        errors.append("harness.branch_ref is not the exact verification branch")
    if harness.get("workflow_name") != WORKFLOW_NAME:
        errors.append("harness.workflow_name is not the registered prototype workflow")
    if harness.get("workflow_ref") != WORKFLOW_REF:
        errors.append("harness.workflow_ref is not the exact registered workflow ref")
    if harness.get("workflow_dispatch") is not True:
        errors.append("harness.workflow_dispatch must be true")
    if harness.get("repository") != TRUSTED_REPOSITORY:
        errors.append("harness.repository is not the trusted repository")
    if harness.get("clean_tree") is not True:
        errors.append("harness.clean_tree must be true")
    helper = _mapping(harness.get("helper"), "harness.helper", errors)
    if helper.get("example") != FIXTURE_EXAMPLE or helper.get("feature") != FIXTURE_FEATURE:
        errors.append("harness.helper is not the fixture-only installed-key example")
    if helper.get("source_sha") != harness_sha:
        errors.append("harness.helper.source_sha must equal the reviewed harness SHA")
    if helper.get("pe_machine") != ARCH:
        errors.append("harness.helper.pe_machine must be x64")
    if not base.is_sha256(helper.get("sha256")):
        errors.append("harness.helper.sha256 is not a lowercase 64-hex digest")
    if not isinstance(helper.get("crate_name"), str) or not helper.get("crate_name"):
        errors.append("harness.helper.crate_name is missing")

    product = _mapping(record.get("product"), "product", errors)
    if product.get("archive_sha") != PRODUCT_ARCHIVE_SHA:
        errors.append("product.archive_sha is not the pinned exact product archive SHA")
    if product.get("resolved_commit") != PRODUCT_ARCHIVE_SHA:
        errors.append("product.resolved_commit is not the exact product archive SHA")
    if product.get("is_ancestor_of_harness") is not True:
        errors.append("product.is_ancestor_of_harness must be true")
    if product.get("separate_from_harness") is not True:
        errors.append("product.separate_from_harness must be true")
    if harness_sha == PRODUCT_ARCHIVE_SHA:
        errors.append("the harness reviewed SHA and product archive SHA are not separate")
    version = config.get("version")
    expected_name = f"alloto-desktop_{version}_{ARCH}-setup.exe"
    if product.get("version") != version:
        errors.append(f"product.version {product.get('version')!r} is not {version!r}")
    installer = _mapping(product.get("installer"), "product.installer", errors)
    if installer.get("name") != expected_name:
        errors.append("product.installer.name is not the exact product installer name")
    if not base.is_sha256(installer.get("sha256")):
        errors.append("product.installer.sha256 is not a lowercase 64-hex digest")
    if not _positive_int(installer.get("bytes")):
        errors.append("product.installer.bytes must be a positive integer")
    staged = _mapping(product.get("staged_binary"), "product.staged_binary", errors)
    if not base.is_sha256(staged.get("sha256")):
        errors.append("product.staged_binary.sha256 is not a lowercase 64-hex digest")
    if staged.get("pe_machine") != ARCH:
        errors.append("product.staged_binary.pe_machine must be x64")
    if product.get("installed_exe_sha256") != staged.get("sha256"):
        errors.append("product.installed_exe_sha256 must equal the staged product digest")
    if product.get("installed_exe_pe_machine") != ARCH:
        errors.append("product.installed_exe_pe_machine must be x64")
    if product.get("package_exit_code") != 0 or product.get("rebuild_exit_code") != 0:
        errors.append("product package and external-NSIS rebuild must both exit 0")

    known = product.get("known_folder")
    if not isinstance(known, str) or not known:
        errors.append("product.known_folder is missing")
        known_path = None
    else:
        try:
            known_path = base.parse_windows_path(known, "product.known_folder")
        except base.ContractError as exc:
            errors.append(f"product.known_folder: {exc}")
            known_path = None
    if known_path is not None:
        default_root, data_root = base.derive_roots(known_path, config["productName"])
        data_parent = data_root.parent
        preferences_path = base.join_windows(data_root, PREFERENCES_FILE_NAME)
        if product.get("default_install_root") != str(default_root):
            errors.append("product.default_install_root is not the native default root")
        if product.get("data_root") != str(data_root):
            errors.append("product.data_root is not the native AllotoData desktop root")
        if product.get("data_parent") != str(data_parent):
            errors.append("product.data_parent is not the native AllotoData root")
        if base.paths_overlap(default_root, data_root):
            errors.append("the default install root overlaps the data root")
        registry = _mapping(product.get("registry"), "product.registry", errors)
        observed_root = registry.get("observed_install_root")
        if not isinstance(observed_root, str) or not observed_root:
            errors.append("product.registry.observed_install_root is missing")
        else:
            try:
                parsed_root = base.parse_windows_path(
                    observed_root, "product.registry.observed_install_root"
                )
            except base.ContractError as exc:
                errors.append(str(exc))
            else:
                if not base.same_path(parsed_root, default_root):
                    errors.append(
                        "product.registry.observed_install_root is not the native default root"
                    )
        if registry.get("display_version") != version:
            errors.append("product.registry.display_version is not the packaged version")
        if not isinstance(registry.get("observed_registry_view"), str):
            errors.append("product.registry.observed_registry_view is missing")
    else:
        preferences_path = None

    preconditions = _mapping(record.get("preconditions"), "preconditions", errors)
    for name in REQUIRED_PRECONDITIONS:
        if preconditions.get(name) is not True:
            errors.append(f"precondition {name!r} was not satisfied")

    install = _mapping(record.get("install"), "install", errors)
    if install.get("args") != ["/S", "/NS"]:
        errors.append("install.args must be exactly ['/S', '/NS']")
    if install.get("exit_code") != 0 or install.get("error") is not None:
        errors.append("install did not exit 0 cleanly")

    egress = _mapping(record.get("egress_block"), "egress_block", errors)
    if not isinstance(egress.get("rule_name"), str) or not egress.get("rule_name"):
        errors.append("egress_block.rule_name is missing")
    if egress.get("direction") != "Outbound" or egress.get("action") != "Block":
        errors.append("egress_block must be an Outbound Block rule")
    program = egress.get("program")
    if not isinstance(program, str) or not program.replace("\\", "/").lower().endswith(
        f"/{DESKTOP_EXECUTABLE_NAME}"
    ):
        errors.append("egress_block.program is not the installed desktop executable")
    for flag in (
        "created_before_first_launch",
        "verified",
        "active_during_all_launches",
        "removed_after",
        "removed_verified",
    ):
        if egress.get(flag) is not True:
            errors.append(f"egress_block.{flag} must be true")
    if egress.get("safe_flags") != SAFE_FLAGS:
        errors.append("egress_block.safe_flags must record the two safe preference flags off")

    credential = _mapping(record.get("credential"), "credential", errors)
    if credential.get("target") != CREDENTIAL_TARGET:
        errors.append(f"credential.target is not the actual product entry {CREDENTIAL_TARGET!r}")
    if credential.get("helper") != helper:
        errors.append("credential.helper must match harness.helper")
    preflight = _mapping(credential.get("preflight_before_seed"), "credential.preflight_before_seed", errors)
    if preflight.get("command") != "preflight" or preflight.get("outcome") != "missing":
        errors.append("credential preflight must report missing before seed")
    seed = _mapping(credential.get("seed"), "credential.seed", errors)
    if seed.get("command") != "seed" or seed.get("outcome") != "stored-and-verified":
        errors.append("credential seed must store and verify synthetic A")
    _credential_command(credential, "before:absent_entry", "preflight", "missing", errors)
    _credential_command(credential, "after:absent_entry", "preflight", "missing", errors)
    for scenario in SCENARIOS:
        if scenario["credential"] == "seeded_a":
            _credential_command(
                credential, f"before:{scenario['name']}", "verify-a", "match", errors
            )
            _credential_command(
                credential, f"after:{scenario['name']}", "verify-a", "match", errors
            )
    delete = _mapping(credential.get("cleanup_delete_if_a"), "credential.cleanup_delete_if_a", errors)
    if delete.get("command") != "delete-if-a" or delete.get("outcome") != "removed-and-missing":
        errors.append("credential cleanup must delete only synthetic A and verify absence")
    final_preflight = _mapping(credential.get("final_preflight"), "credential.final_preflight", errors)
    if final_preflight.get("command") != "preflight" or final_preflight.get("outcome") != "missing":
        errors.append("credential final preflight must report missing after cleanup")

    preferences = _mapping(record.get("preferences"), "preferences", errors)
    if preferences_path is not None and preferences.get("path") != str(preferences_path):
        errors.append("preferences.path is not the actual LocalAppData preferences file")
    if preferences.get("initial_root_absent") is not True:
        errors.append("preferences.initial_root_absent must be true")
    if preferences.get("root_created_by_trial") is not True:
        errors.append("preferences.root_created_by_trial must be true")
    if preferences.get("cleanup_removed") is not True:
        errors.append("preferences.cleanup_removed must be true")

    scenarios = record.get("scenarios")
    observed_summary: list[dict[str, Any]] = []
    if not isinstance(scenarios, list):
        errors.append("observation.scenarios must be a list")
        scenarios = []
    names = [
        entry.get("name") for entry in scenarios if isinstance(entry, dict)
    ]
    if names != list(SCENARIO_NAMES):
        errors.append(
            f"observation.scenarios names {names!r} are not the planned order {list(SCENARIO_NAMES)!r}"
        )
    for index, scenario in enumerate(SCENARIOS):
        entry = scenarios[index] if index < len(scenarios) and isinstance(scenarios[index], dict) else {}
        label = f"scenario {scenario['name']}"
        if not entry:
            errors.append(f"{label}: missing observation record")
            continue
        if entry.get("expected") != scenario["expect"]:
            errors.append(f"{label}: recorded expectation is not {scenario['expect']!r}")
        prefs = _mapping(entry.get("preferences"), f"{label}.preferences", errors)
        expected_digest = preferences_digest(scenario["remember"])
        if prefs.get("remember") != scenario["remember"]:
            errors.append(f"{label}: remember mode is not {scenario['remember']!r}")
        if prefs.get("safe_flags") != SAFE_FLAGS:
            errors.append(f"{label}: safe flags are not the two switches off")
        if prefs.get("payload_sha256") != expected_digest["sha256"]:
            errors.append(f"{label}: preferences payload digest is not the actual v1 record")
        if prefs.get("payload_bytes") != expected_digest["bytes"]:
            errors.append(f"{label}: preferences payload byte count is not the actual v1 record")
        if prefs.get("before_sha256") != expected_digest["sha256"]:
            errors.append(f"{label}: preferences before-launch digest mismatch")
        if prefs.get("after_sha256") != expected_digest["sha256"]:
            errors.append(f"{label}: preferences after-launch digest mismatch")
        if prefs.get("unchanged") is not True:
            errors.append(f"{label}: preferences changed during launch")
        locked = bool(scenario["exclusive_lock"])
        if prefs.get("exclusive_lock") is not locked:
            errors.append(f"{label}: exclusive_lock must be {locked}")
        if prefs.get("exclusive_lock_verified") is not locked:
            errors.append(f"{label}: exclusive_lock_verified must be {locked}")

        expected_before = "missing" if scenario["credential"] == "missing" else "match"
        before = _mapping(entry.get("credential_before"), f"{label}.credential_before", errors)
        if before.get("outcome") != expected_before:
            errors.append(f"{label}: credential before launch is not {expected_before!r}")
        after = _mapping(entry.get("credential_after"), f"{label}.credential_after", errors)
        if after.get("outcome") != expected_before:
            errors.append(f"{label}: credential after launch is not {expected_before!r}")

        launch = _mapping(entry.get("launch"), f"{label}.launch", errors)
        pid = launch.get("pid")
        if not _positive_int(pid):
            errors.append(f"{label}: launch.pid must be a positive integer")
        if launch.get("ordinary") is not True or launch.get("probe") is not False:
            errors.append(f"{label}: launch must be the ordinary zero-argument process")
        if launch.get("args") != []:
            errors.append(f"{label}: launch arguments must be empty")
        if launch.get("exe_sha256") != product.get("installed_exe_sha256"):
            errors.append(f"{label}: launched executable digest is not the installed product")
        window = _mapping(launch.get("visible_window"), f"{label}.visible_window", errors)
        if window.get("found") is not True:
            errors.append(f"{label}: no ordinary visible window was observed")
        if window.get("title") != ORDINARY_WINDOW_TITLE:
            errors.append(f"{label}: window title is not {ORDINARY_WINDOW_TITLE!r}")
        if window.get("title") == PROBE_WINDOW_TITLE:
            errors.append(f"{label}: probe window must never be used")
        if window.get("visible") is not True or window.get("pid") != pid:
            errors.append(f"{label}: visible window is not bound to the launched PID")
        hwnd = window.get("hwnd")
        if not _positive_int(hwnd):
            errors.append(f"{label}: visible window hwnd must be positive")

        errors.extend(
            _evidence_record_errors(
                entry.get("witness"), scenario, pid, hwnd, f"{label}.witness"
            )
        )

        stop = _mapping(entry.get("stop"), f"{label}.stop", errors)
        if stop.get("terminated") is not True:
            errors.append(f"{label}: the launched PID was not terminated")
        if not isinstance(stop.get("exit_code"), int) or isinstance(stop.get("exit_code"), bool):
            errors.append(f"{label}: stop.exit_code must be recorded")
        witness = entry.get("witness") if isinstance(entry.get("witness"), dict) else {}
        observed_summary.append(
            {
                "name": scenario["name"],
                "expected": scenario["expect"],
                "expected_label": scenario["expect_label"],
                "file": witness.get("file"),
                "captured": witness.get("captured"),
                "width": witness.get("width"),
                "height": witness.get("height"),
                "bytes": witness.get("bytes"),
                "sha256": witness.get("sha256"),
            }
        )

    cleanup = _mapping(record.get("cleanup"), "cleanup", errors)
    for flag in (
        "credential_deleted_only_if_a",
        "credential_target_missing_after",
        "preferences_removed",
        "egress_rule_removed",
    ):
        if cleanup.get(flag) is not True:
            errors.append(f"cleanup.{flag} must be true")

    _evidence_directory_errors(evidence_dir, temp_root, record, scenarios, errors)

    verdict = {
        "verdict": "SETUP_OK" if not errors else "FAIL",
        "automated_setup": "passed" if not errors else "failed",
        "key_state": HUMAN_KEY_STATE,
        "errors": errors,
        "scenarios": observed_summary,
        "reviewed_sha": harness_sha,
        "product_archive_sha": product.get("archive_sha"),
    }
    return errors, verdict


def _load_json(path: Path, label: str) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise InstalledKeyContractError(f"cannot read {label} {path}: {exc}") from exc


def _harden_console_streams() -> None:
    """Keep redirected non-UTF-8 console streams from raising UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="backslashreplace")


def render_summary(verdict: dict[str, Any], observation: Any) -> str:
    record = observation if isinstance(observation, dict) else {}
    harness = record.get("harness") if isinstance(record.get("harness"), dict) else {}
    product = record.get("product") if isinstance(record.get("product"), dict) else {}
    passed = verdict.get("verdict") == "SETUP_OK" and not verdict.get("errors")
    lines = [
        "",
        "### Windows installed-key startup trial",
        "",
        f"- automated setup and controls: **{verdict.get('verdict')}**",
        f"- automated setup verified: **{'yes' if passed else 'no'}**",
        "- manual visual review: **pending**",
        f"- key state: **{verdict.get('key_state', HUMAN_KEY_STATE)}**",
        f"- harness reviewed SHA: `{harness.get('reviewed_sha')}`",
        f"- exact product archive SHA: `{product.get('archive_sha')}`",
        f"- installer SHA-256: `{(product.get('installer') or {}).get('sha256') if isinstance(product.get('installer'), dict) else None}`",
        f"- installed executable SHA-256: `{product.get('installed_exe_sha256')}`",
        "",
        "| scenario | expected state for human review | evidence file | captured client | capture |",
        "| --- | --- | --- | --- | --- |",
    ]
    for scenario in verdict.get("scenarios", []):
        size = (
            f"{scenario.get('width')}x{scenario.get('height')}"
            if scenario.get("width") and scenario.get("height")
            else "missing"
        )
        captured = "captured" if scenario.get("captured") is True else "unproven"
        lines.append(
            f"| {scenario.get('name')} | {scenario.get('expected_label')} | "
            f"{scenario.get('file')} | {size} | {captured} |"
        )
    if passed:
        lines.extend(
            [
                "",
                "The automated verdict verified only the hosted setup, fixture/credential and "
                "preferences controls, cleanup, and capture provenance (exactly one verified "
                "foreground, unobstructed cropped app-client PNG per scenario). It does not "
                "interpret pixels, thresholds, or OCR and does not judge the Key state: "
                f"**{HUMAN_KEY_STATE}**. Inspect the five evidence PNGs listed in the table "
                "above against the expected states; only a successful final workflow step "
                "claims an evidence upload and records its artifact link.",
                "",
                "Verified on this fresh GitHub-hosted windows-2022 runner: the exact pinned "
                "product archive was built with the guarded package-windows.ps1 and rebuilt with "
                "the witnessed external makensis; the package was installed silently with /S /NS; "
                "synthetic key A was seeded through the fixture-only credentials helper at the "
                "actual product entry after a missing preflight, and deleted only when exactly A; "
                "the actual LocalAppData preferences record was seeded with the two safe switches "
                "off; each launch was the ordinary zero-argument installed window.",
                "",
                "Not claimed: Key state judgement, human visual review, OCR, accessibility-tree "
                "text, keyboard or mouse interaction, Settings clicks, macOS or ARM64 behavior, "
                "signed or released packages, network egress beyond the temporary exact-program "
                "outbound firewall block, or any production contact. Missing evidence, an "
                "unavailable desktop, occlusion, or a privacy obstruction is unproven and never "
                "passes.",
                "",
            ]
        )
    else:
        lines.extend(
            [
                "",
                "Automated setup and controls failed, so no automated installed-key startup "
                "result is claimed: installation, credential seeding or cleanup, preferences "
                "controls, completed launches, captures, and evidence upload are not claimed as "
                "completed. Only the failures and diagnostics above are supported. The Key state "
                f"is not judged: **{HUMAN_KEY_STATE}**; manual visual review is pending.",
                "",
            ]
        )
    if verdict.get("errors"):
        lines.append("Failures:")
        lines.extend(f"- {error}" for error in verdict["errors"])
        lines.append("")
    return "\n".join(lines) + "\n"


def _append_summary(path: Path | None, text: str) -> None:
    if path is None:
        return
    with path.open("a", encoding="utf-8") as stream:
        stream.write(text)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--bind-dispatch", action="store_true")
    parser.add_argument("--reviewed-sha", required=True)
    parser.add_argument("--observation", type=Path)
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--github-summary", type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    _harden_console_streams()
    args = parse_args(argv)
    if args.bind_dispatch:
        head = git_head(REPO_ROOT)
        clean = git_status_clean(REPO_ROOT)
        errors = dispatch_binding_errors(
            args.reviewed_sha, dict(os.environ), head, clean_tree=clean
        )
        errors.extend(product_archive_binding_errors(REPO_ROOT, args.reviewed_sha))
        lines = [
            "",
            "### Reviewed dispatch binding",
            "",
            f"- harness reviewed SHA (dispatched commit / clean HEAD): `{args.reviewed_sha}`",
            f"- exact product archive SHA (pinned, separate): `{PRODUCT_ARCHIVE_SHA}`",
            f"- workflow: `{WORKFLOW_REF}`",
            "",
        ]
        if errors:
            for error in errors:
                print(f"FAIL  {error}", file=sys.stderr)
            lines.append("- binding: **FAIL**")
            lines.extend(f"  - {error}" for error in errors)
            lines.append("")
            _append_summary(args.github_summary, "\n".join(lines) + "\n")
            return 1
        print(
            f"bind=passed harness_reviewed_sha={args.reviewed_sha} "
            f"product_archive_sha={PRODUCT_ARCHIVE_SHA}"
        )
        lines.append("- binding: **passed**")
        lines.append("")
        _append_summary(args.github_summary, "\n".join(lines) + "\n")
        return 0
    if args.observation is None:
        print("FAIL  --observation is required unless --bind-dispatch is used", file=sys.stderr)
        return 2
    if args.evidence_dir is None:
        print("FAIL  --evidence-dir is required for the automated verdict", file=sys.stderr)
        return 2
    try:
        observation = _load_json(args.observation, "observation")
        config = base.load_config()
    except (InstalledKeyContractError, base.ContractError, OSError) as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        _append_summary(
            args.github_summary,
            "\n".join(
                [
                    "",
                    "### Windows installed-key startup trial",
                    "",
                    "- automated setup and controls: **FAIL**",
                    "- automated setup verified: **no**",
                    "- manual visual review: **pending**",
                    f"- key state: **{HUMAN_KEY_STATE}**",
                    f"- the observation could not be evaluated: {type(exc).__name__}",
                    "- no automated installed-key startup result is claimed.",
                    "",
                ]
            )
            + "\n",
        )
        return 1
    errors, verdict = evaluate(
        observation,
        config,
        reviewed_sha=args.reviewed_sha,
        evidence_dir=args.evidence_dir,
    )
    for scenario in verdict.get("scenarios", []):
        print(
            f"scenario  {scenario['name']}: expected {scenario['expected_label']} "
            f"evidence {scenario['file']} captured {scenario['captured']} "
            f"size {scenario['width']}x{scenario['height']}"
        )
    for error in errors:
        print(f"FAIL  {error}", file=sys.stderr)
    print(f"verdict={verdict['verdict']}")
    print(f"key_state={KEY_STATE_MACHINE}")
    _append_summary(args.github_summary, render_summary(verdict, observation))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
