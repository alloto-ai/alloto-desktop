#!/usr/bin/env python3
"""Shared fail-closed contract for the trial macOS Intel in-place proof.

This binds the observer to the product's actual compiled fixture seam rather
than to an invented side channel:

* the nondefault ``inplace-update-test`` feature (which enables the hosted
  ``update-test`` synthetic ordinary session and strict fixture route),
* the sanitized product markers printed by the app, helper, candidate, and
  restored old relaunch (``ALLOTO_UPDATE_TEST_*``, ``ALLOTO_UPDATE_WINDOW_READY``,
  ``ALLOTO_INPLACE_*``),
* the durable product record at
  ``<case_root>/updater/activation/<txn>/state.json`` with schema
  ``alloto-desktop-in-place-trial/v1``.

``fixture_source_problems`` recognizes the compiled fixture confinement
contract in the desktop source before any launch: every fixture launch,
including the helper's product relaunch, must carry the fixture environment and
must stay on the synthetic, in-memory session with no ordinary preferences,
Keychain, or network fallback. Nothing here launches an app, opens a socket,
signs bytes, reads a credential, or writes a file.
"""

from __future__ import annotations

import re
from pathlib import Path

DEFAULT_FEATURE = "inplace-update-test"
CASE_ENV_ROOT = "ALLOTO_UPDATE_TEST_ROOT"
CASE_ENV_PORT = "ALLOTO_UPDATE_TEST_PORT"
CASE_ENV_CASE = "ALLOTO_UPDATE_TEST_CASE"
CASE_ENV_NAMES = (CASE_ENV_ROOT, CASE_ENV_PORT, CASE_ENV_CASE)
RENDEZVOUS_ENV = "ALLOTO_UPDATE_TEST_RENDEZVOUS"
CASE_VALUES = ("ready", "no-ready", "tampered", "startup-recovery")
STARTUP_RECOVERY_CASE = "startup-recovery"

UPDATER_DIR = "updater"
ACTIVATION_DIR = "activation"
STATE_FILE = "state.json"
HELPER_NAME = "alloto-update-helper"
STATE_SCHEMA = "alloto-desktop-in-place-trial/v1"
HELPER_READY_TIMEOUT_SECONDS = 30
TRIAL_RECORD_KEYS = (
    "schema",
    "txn",
    "phase",
    "version",
    "architecture",
    "bundle_token",
    "installed_app",
    "candidate_app",
    "payload_sha256",
    "payload_size",
    "helper_sha256",
    "helper_pid",
    "helper_start_sec",
    "helper_start_usec",
    "old_pid",
    "old_start_sec",
    "old_start_usec",
    "child_pid",
    "child_start_sec",
    "child_start_usec",
    "failure",
)
TRIAL_PHASES = (
    "prepared",
    "armed",
    "swapping",
    "swapped",
    "spawned",
    "child-stopped",
    "rolling-back",
    "rolled-back",
    "committed",
    "recovery-required",
    "swap-failed",
)
TRIAL_FAILURES = ("spawn-failed", "window-timeout", "child-exited", "invalid-ack")

MARKER_CHECK = "ALLOTO_UPDATE_TEST_CHECK"
MARKER_STAGED = "ALLOTO_UPDATE_TEST_STAGED"
MARKER_RESTART_ARMED = "ALLOTO_UPDATE_TEST_RESTART_ARMED"
MARKER_INTEGRITY_REJECTED = "ALLOTO_UPDATE_TEST_INTEGRITY_REJECTED"
ARTIFACT_INTEGRITY = "stage=download reason=artifact-integrity"
MARKER_NO_READY = "ALLOTO_UPDATE_TEST_NO_READY"
MARKER_REFUSED = "ALLOTO_UPDATE_TEST_REFUSED"
MARKER_WINDOW_READY = "ALLOTO_UPDATE_WINDOW_READY"
MARKER_WINDOW_READY_FAILED = "ALLOTO_UPDATE_WINDOW_READY_FAILED"
MARKER_COMMITTED = "ALLOTO_INPLACE_COMMITTED"
MARKER_ROLLED_BACK = "ALLOTO_INPLACE_ROLLED_BACK"
MARKER_RECOVERY_REQUIRED = "ALLOTO_INPLACE_RECOVERY_REQUIRED"
MARKER_INPLACE_ERROR = "ALLOTO_INPLACE_ERROR"
MARKER_READY_TIMEOUT = "ALLOTO_INPLACE_READY_TIMEOUT"
MARKER_STARTUP_FRAME = "ALLOTO_INPLACE_STARTUP_FRAME"
MARKER_STARTUP_COMMITTED = "ALLOTO_INPLACE_STARTUP_COMMITTED"

# Check compiled evidence in its owning binary. The helper cannot prove the
# app's feature-only confinement; the app does not emit helper results.
APP_COMPILED_MARKERS = (
    MARKER_CHECK,
    MARKER_STAGED,
    MARKER_RESTART_ARMED,
    MARKER_INTEGRITY_REJECTED,
    ARTIFACT_INTEGRITY,
    MARKER_NO_READY,
    MARKER_REFUSED,
    MARKER_WINDOW_READY,
    MARKER_WINDOW_READY_FAILED,
    MARKER_STARTUP_FRAME,
    MARKER_STARTUP_COMMITTED,
)
# Helper-owned sanitized marks. STATE_SCHEMA is deliberately not a byte guard:
# the helper only compares `record.schema != TXN_SCHEMA`, an equality against a
# constant that the optimizer folds into integer immediates, so the literal
# need not survive as one contiguous string in the helper's bytes. The schema is
# still bound from source (the `const TXN_SCHEMA` token above) and from the real
# state.json record validated by the observer.
HELPER_COMPILED_MARKERS = (
    MARKER_COMMITTED,
    MARKER_ROLLED_BACK,
    MARKER_RECOVERY_REQUIRED,
    MARKER_INPLACE_ERROR,
    MARKER_READY_TIMEOUT,
)


def _read(path: Path, problems: list[str]) -> str:
    try:
        if path.is_symlink() or not path.is_file():
            problems.append(f"missing desktop fixture source: {path}")
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as error:
        problems.append(f"cannot read {path}: {error}")
        return ""


def fixture_source_problems(repo: Path, feature: str = DEFAULT_FEATURE) -> list[str]:
    """Return missing pieces of the recognized compiled fixture contract."""
    problems: list[str] = []
    desktop = repo / "crates" / "alloto-desktop"
    main_text = _read(desktop / "src" / "main.rs", problems)
    updater_mod = _read(desktop / "src" / "updater" / "mod.rs", problems)
    updater_inplace = _read(desktop / "src" / "updater" / "inplace.rs", problems)
    ordinary = _read(desktop / "src" / "ui" / "ordinary.rs", problems)
    credentials = _read(desktop / "src" / "ui" / "credentials.rs", problems)
    manifest_path = desktop / "Cargo.toml"
    manifest_text = _read(manifest_path, problems)

    def need(label: str, text: str, token: str) -> None:
        if token not in text:
            problems.append(f"{label} is missing {token!r}")

    def need_pattern(label: str, text: str, pattern: str) -> None:
        if re.search(pattern, text, flags=re.DOTALL) is None:
            problems.append(f"{label} does not match the recognized fixture contract pattern {pattern!r}")

    if manifest_text:
        feature_match = re.search(
            rf"(?m)^\s*{re.escape(feature)}\s*=\s*(\[[^\]]*\])", manifest_text
        )
        if feature_match is None or '"update-test"' not in feature_match.group(1):
            problems.append(
                f"the {feature!r} feature must enable the compiled 'update-test' fixture session"
            )
        default_match = re.search(r"(?m)^\s*default\s*=\s*(\[[^\]]*\])", manifest_text)
        if default_match is not None and (
            f'"{feature}"' in default_match.group(1) or '"update-test"' in default_match.group(1)
        ):
            problems.append("the fixture feature and update-test must never be enabled by default")

    # main.rs: the guarded case trigger and the inert no-case baseline route.
    for token in (
        "case_variables_present",
        "update_test_route_available()",
        "run_update_trial_from_env()",
        "case_trigger",
        "ALLOTO_UPDATE_TEST_REFUSED",
        "ALLOTO_UPDATE_READY_FD",
        "ALLOTO_UPDATE_FAILED",
        "ALLOTO_UPDATE_WINDOW_READY",
    ):
        need("main.rs", main_text, token)
    need_pattern(
        "main.rs fixture guard",
        main_text,
        r"case_variables_present\s*&&\s*!alloto_desktop::updater::update_test_route_available\(\)",
    )
    need_pattern(
        "main.rs inert baseline route",
        main_text,
        r"case_trigger\s*&&\s*alloto_desktop::updater::run_update_trial_from_env\(\)\s*==\s*0",
    )
    need_pattern(
        "main.rs startup recovery second-frame ordering",
        main_text,
        r"if\s+recovery\.mark_second_frame\(\)\s*\{\s*let\s+_\s*=\s*recovery\.finish\(\);",
    )

    # updater/mod.rs: fixture route, no production fallback, sanitized marks.
    for token in (
        "fixture_installed_executable",
        "route_guard_ok",
        "fixture_installed_matches",
        'target_arch = "x86_64"',
        MARKER_INTEGRITY_REJECTED,
        ARTIFACT_INTEGRITY,
        MARKER_REFUSED,
        MARKER_CHECK,
        MARKER_STAGED,
        MARKER_RESTART_ARMED,
    ):
        need("updater/mod.rs", updater_mod, token)
    need_pattern(
        "updater/mod.rs fixture-only backend",
        updater_mod,
        r'#\[cfg\(feature = "update-test"\)\]\s*fn backend_for_build\(\) -> Option<Arc<dyn UpdateBackend>> \{\s*hosted::backend_from_env\(\)\s*\}',
    )
    need_pattern(
        "updater/mod.rs production fallback gate",
        updater_mod,
        r'#\[cfg\(not\(feature = "update-test"\)\)\]\s*fn backend_for_build\(\) -> Option<Arc<dyn UpdateBackend>> \{\s*production_backend\(\)\s*\}',
    )

    # ui/ordinary.rs and ui/credentials.rs: synthetic, store-free fixture session.
    need("ui/ordinary.rs", ordinary, "OrdinaryCore::test_endpoint_disabled()")
    need_pattern(
        "ui/ordinary.rs synthetic fixture session",
        ordinary,
        r'#\[cfg\(feature = "update-test"\)\]\s*return session_for_core\(\s*OrdinaryCore::test_endpoint_disabled\(\)',
    )
    need_pattern(
        "ui/ordinary.rs production session gate",
        ordinary,
        r'#\[cfg\(all\(not\(feature = "update-test"\), not\(feature = "test-endpoint"\)\)\)\]\s*production_session\(',
    )
    need_pattern(
        "ui/credentials.rs session-only fixture credentials",
        credentials,
        r'#\[cfg\(any\(test, feature = "test-endpoint", feature = "update-test"\)\)\]\s*pub\(super\) struct SessionOnlyCredentials',
    )

    # updater/inplace.rs: durable record, helper, environment preservation and marks.
    for token in (
        'const STATE_FILE: &str = "state.json";',
        'const ACTIVATION_DIR: &str = "activation";',
        f'const TXN_SCHEMA: &str = "{STATE_SCHEMA}";',
        "const READY_TIMEOUT: Duration = Duration::from_secs(30);",
        "const UPDATE_TEST_ENV",
        "fn helper_environment()",
        "fn child_environment(",
        "fn rollback(",
        "ALLOTO_UPDATE_FAILED",
        "fn wait_for_ready(",
        "ReadyOutcome::Timeout",
        '"window-timeout"',
        '"child-exited"',
        MARKER_COMMITTED,
        MARKER_ROLLED_BACK,
        MARKER_RECOVERY_REQUIRED,
        MARKER_INPLACE_ERROR,
        MARKER_READY_TIMEOUT,
        "struct TrialRecord",
        "fn sync_file(",
        "fn sync_directory_handle(",
        "fn sync_pinned_parents(",
        "fn prepare_startup_recovery(",
        "fn verify_recovered_bundles(",
        "fn fixture_swapped_rendezvous(",
        "fn fixture_supervisor_main(",
        "ALLOTO_INPLACE_OLD_EXIT",
        "fn certify_terminal_record(",
        "fn reflush_exact_record(",
        "fn mark_second_frame(",
        "if !self.second_frame.get()",
        MARKER_STARTUP_FRAME,
        MARKER_STARTUP_COMMITTED,
        "alloto-fixture-helper-reap/v2",
        "HELPER_SIGKILL_DEADLINE",
        "RENDEZVOUS_ENV",
    ):
        need("updater/inplace.rs", updater_inplace, token)
    need_pattern(
        "updater/inplace.rs shared pre-exchange old-exit gate",
        updater_inplace,
        r'(?s)if\s+!wait_parent_exit\(\s*kq_file\.as_raw_fd\(\),\s*arm\.old_pid,\s*'
        r'Instant::now\(\) \+ EXIT_TIMEOUT,?\s*\)\s*\{\s*return Ok\(mark_recovery\('
        r'&mut record, &txn_root, "parent-exit"\)\);\s*\}\s*drop\(kq_file\);'
        r'.*?layout\.pair\.exchange\(false, &layout\.lock_path\)',
    )
    trial_record = re.search(r"struct TrialRecord\s*\{([^}]+)\}", updater_inplace)
    for key in TRIAL_RECORD_KEYS:
        need_pattern(
            "updater/inplace.rs TrialRecord",
            trial_record.group(1) if trial_record else "",
            rf"(?m)^\s*{key}\s*:",
        )
    env_block = re.search(
        r"const UPDATE_TEST_ENV[^=]*=\s*\[(.*?)\];", updater_inplace, flags=re.DOTALL
    )
    env_names = (
        "RUNNER_TEMP",
        CASE_ENV_ROOT,
        CASE_ENV_PORT,
        CASE_ENV_CASE,
        "ALLOTO_UPDATE_TEST_TXN",
        RENDEZVOUS_ENV,
    )
    if env_block is None or any(f'"{name}"' not in env_block.group(1) for name in env_names):
        problems.append(
            "updater/inplace.rs UPDATE_TEST_ENV must preserve RUNNER_TEMP and all fixture case/txn variables across relaunch"
        )
    if updater_inplace.count("for name in UPDATE_TEST_ENV") < 2:
        problems.append(
            "updater/inplace.rs must pass UPDATE_TEST_ENV to both the helper and the product relaunch children"
        )
    return problems


def parse_swap_token(text: object) -> dict:
    """Parse the exact pre-swap PinnedSwap evidence recorded in state.json.

    Format: ``parent_dev:parent_ino:candidate_dev:candidate_ino`` then the old
    bundle token and new bundle token, each ``bundle_dev:bundle_ino:
    executable_dev:executable_ino:sha256`` (14 lowercase hex/colon fields).
    Raises ValueError for any other shape.
    """
    if not isinstance(text, str):
        raise ValueError("bundle_token is not a string")
    fields = text.split(":")
    if len(fields) != 14:
        raise ValueError("bundle_token does not have 14 fields")

    def vnode(dev: str, ino: str) -> dict:
        if not (dev and ino and len(dev) <= 16 and len(ino) <= 16):
            raise ValueError("bundle_token vnode field is empty or overlong")
        if not all(character in "0123456789abcdef" for character in dev + ino):
            raise ValueError("bundle_token vnode field is not lowercase hex")
        return {"dev": int(dev, 16), "ino": int(ino, 16)}

    def bundle_token(part: list[str]) -> dict:
        if len(part) != 5:
            raise ValueError("bundle_token bundle field is malformed")
        digest = part[4]
        if len(digest) != 64 or any(character not in "0123456789abcdef" for character in digest):
            raise ValueError("bundle_token digest is not a lowercase SHA-256")
        return {
            "bundle": vnode(part[0], part[1]),
            "executable": vnode(part[2], part[3]),
            "digest": digest,
        }

    return {
        "parent": vnode(fields[0], fields[1]),
        "candidate": vnode(fields[2], fields[3]),
        "old": bundle_token(fields[4:9]),
        "new": bundle_token(fields[9:14]),
    }


def bundle_token_from_state(bundle: dict) -> dict:
    """Build the same token component from an observed bundle_state dict."""
    return {
        "bundle": {"dev": int(bundle["app"]["dev"]), "ino": int(bundle["app"]["ino"])},
        "executable": {
            "dev": int(bundle["executable"]["dev"]),
            "ino": int(bundle["executable"]["ino"]),
        },
        "digest": bundle["executable"]["sha256"],
    }


def compiled_marker_problems(payload: bytes, markers: tuple[str, ...]) -> list[str]:
    """Return compiled fixture contract markers absent from executable bytes."""
    return [
        f"executable is missing compiled fixture marker {marker!r}"
        for marker in markers
        if marker.encode("utf-8") not in payload
    ]
