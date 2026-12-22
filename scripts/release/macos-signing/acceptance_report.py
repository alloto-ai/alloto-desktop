#!/usr/bin/env python3
"""Honest, independent post-seal status report for the signing workflow.

The workflow appends this fixed Markdown to the step summary. It reads only the
JSON receipts produced in the same job and prints independent statuses, never
raw tool output, a certificate subject, a Team ID, a secret, a digest, or an
absolute path. A disabled/indeterminate Gatekeeper, a missing receipt, or a
partial lane is reported as not proven and never as a pass.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SAFE_DETAIL = re.compile(r"[a-z][a-z0-9_]{0,63}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
CHECK_ORDER = ("handoff", "append_only", "codesign", "keychain", "probes",
               "teardown")


def _load(path: str | None) -> dict | None:
    if not path:
        return None
    raw = Path(path)
    if raw.is_symlink() or not raw.is_file():
        return None
    try:
        if raw.stat().st_size > (1 << 20):
            return None
        document = json.loads(raw.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    return document if isinstance(document, dict) else None


def _text(container, key: str) -> str | None:
    if not isinstance(container, dict):
        return None
    value = container.get(key)
    return value if isinstance(value, str) and SAFE_DETAIL.fullmatch(value) else None


def _check_line(label: str, record) -> tuple[str, bool]:
    status = _text(record, "status")
    detail = _text(record, "detail")
    if status == "passed":
        return (f"- {label}: passed ({detail})" if detail
                else f"- {label}: passed"), True
    if status is None:
        return f"- {label}: not proven (missing or malformed)", False
    return (f"- {label}: not proven ({status}: {detail})" if detail
            else f"- {label}: not proven ({status})"), False


def _verify_lines(label: str, document: dict | None) -> tuple[list[str], bool]:
    if not isinstance(document, dict):
        return [f"- {label}: not proven (missing or unreadable receipt)"], False
    lines = [f"- {label}:"]
    gate = _text(document.get("gatekeeper"), "status")
    if gate == "enabled":
        lines.append("- Gatekeeper: enabled")
        gate_ok = True
    elif gate is None:
        lines.append("- Gatekeeper: not proven (missing)")
        gate_ok = False
    else:
        lines.append(f"- Gatekeeper: {gate} (not a pass)")
        gate_ok = False
    all_ok = gate_ok
    for section, title in (("app", "app"), ("dmg", "DMG")):
        block = document.get(section)
        if not isinstance(block, dict):
            lines.append(f"- {title}: not proven (missing section)")
            all_ok = False
            continue
        for key in ("signature", "staple") + (("assessment",) if section == "app" else ()):
            line, ok = _check_line(f"{title} {key}", block.get(key))
            lines.append(line)
            all_ok = all_ok and ok
    if document.get("status") != "passed":
        all_ok = False
    if not all_ok:
        lines.append(f"- {label} overall: not proven")
    else:
        lines.append(f"- {label} overall: passed")
    return lines, all_ok


def _accept_lines(document: dict | None) -> tuple[list[str], bool]:
    if not isinstance(document, dict):
        return ["- Developer ID Keychain probe acceptance: not proven (missing)"], False
    status = _text(document, "status")
    checks = document.get("checks")
    all_ok = status == "passed"
    lines = [f"- Developer ID Keychain probe acceptance: "
             f"{'passed' if all_ok else 'not proven'}"
             + ("" if all_ok else f" ({status or 'missing status'})")]
    if isinstance(checks, dict):
        names = [name for name in CHECK_ORDER if name in checks]
        names.extend(sorted(set(checks) - set(CHECK_ORDER)))
        for name in names:
            if SAFE_DETAIL.fullmatch(name):
                line, ok = _check_line(f"Keychain check {name}", checks[name])
                lines.append(line)
                all_ok = all_ok and ok
    if not all_ok:
        lines.append("- Developer ID Keychain probe acceptance overall: not proven")
    return lines, all_ok


def _version(value) -> str | None:
    if isinstance(value, str) and VERSION.fullmatch(value):
        return value
    return None


def _archive_lines(document: dict | None) -> tuple[list[str], bool]:
    if not isinstance(document, dict):
        return ["- sealed archive/manual/external exit-23 trial: not proven (missing)"], False
    ready = _text(document, "status") == "ready"
    sealed = document.get("sealed_artifact_evidence") is True
    lines = [f"- sealed archive/manual/external exit-23 trial: "
             f"{'ready' if ready and sealed else 'not proven'}"]
    all_ok = ready and sealed
    lanes = document.get("lanes") if isinstance(document.get("lanes"), dict) else {}
    success = lanes.get("success") if isinstance(lanes.get("success"), dict) else {}
    failure = lanes.get("failure") if isinstance(lanes.get("failure"), dict) else {}
    overlay = lanes.get("manual_overlay") if isinstance(lanes.get("manual_overlay"), dict) else {}
    apply_record = success.get("apply") if isinstance(success.get("apply"), dict) else {}
    fail_record = failure.get("fail") if isinstance(failure.get("fail"), dict) else {}
    overlay_apply = overlay.get("apply") if isinstance(overlay.get("apply"), dict) else {}

    apply_status = _text(apply_record, "status")
    apply_version = _version(apply_record.get("verified_version"))
    success_ok = apply_status == "ready" and apply_version is not None
    lines.append(f"- archive success lane: {apply_status or 'not proven'}"
                 + (f" (version {apply_version})" if apply_version else ""))
    all_ok = all_ok and success_ok

    fail_status = _text(fail_record, "status")
    failure_ok = fail_status == "restored"
    lines.append(f"- archive failure lane: {fail_status or 'not proven'}")
    controlled = fail_record.get("controlled_failure")
    controlled = controlled if isinstance(controlled, dict) else {}
    exit_code = controlled.get("exit_code")
    exit_ok = exit_code == 23 and not isinstance(exit_code, bool)
    lines.append(f"- controlled exit code: {'23 (proven)' if exit_ok else 'not proven'}")
    external = controlled.get("external_launcher_fault") is True
    lines.append(f"- external launcher exit 23: {'proven' if external else 'not proven'}")
    intact = controlled.get("signed_artifact_intact") is True
    lines.append(f"- signed bundle intact: {'proven' if intact else 'not proven'}")
    crash = controlled.get("product_crash") is True
    lines.append(f"- product crash: {'reported' if crash else 'not reported'}")
    failure_ok = failure_ok and exit_ok and external and intact and not crash
    all_ok = all_ok and failure_ok

    overlay_status = _text(overlay_apply, "status")
    overlay_version = _version(overlay_apply.get("verified_version"))
    same_path = overlay.get("same_path") is True
    overlay_ok = overlay_status == "ready" and same_path and overlay_version is not None
    lines.append(f"- manual overlay lane: {overlay_status or 'not proven'}"
                 + (f" (same path, version {overlay_version})"
                    if overlay_ok and overlay_version else ""))
    all_ok = all_ok and overlay_ok

    retention = _text(document.get("retention"), "status")
    retention_ok = retention == "proven"
    lanes_retention = []
    for lane in ("success", "failure"):
        block = lanes.get(lane) if isinstance(lanes.get(lane), dict) else {}
        lanes_retention.append(_text(block.get("retention"), "status"))
    overlay_retention = _text(overlay.get("retention"), "status")
    retention_ok = (retention_ok and overlay_retention == "proven"
                    and all(value == "proven" for value in lanes_retention))
    lines.append(f"- retention: {'proven' if retention_ok else 'not proven'}")
    all_ok = all_ok and retention_ok
    if not all_ok:
        lines.append("- sealed archive/manual/external exit-23 trial overall: not proven")
    return lines, all_ok


def render(payloads: dict, outcomes: dict) -> str:
    seal_ok = outcomes.get("seal") == "success"
    lines = [
        "### macOS Developer ID signing evidence (local scratch only)",
        "",
        f"- sealing job: {'completed' if seal_ok else 'not completed'}"
        " (signed output is never uploaded or released)",
    ]
    old_lines, old_ok = _verify_lines("old app/DMG verification",
                                      payloads.get("verify_old"))
    new_lines, new_ok = _verify_lines("new app/DMG verification",
                                      payloads.get("verify_new"))
    if outcomes.get("verify_old") in (None, "skipped"):
        old_ok = False
        old_lines.append("- old app/DMG verification: not attempted")
    if outcomes.get("verify_new") in (None, "skipped"):
        new_ok = False
        new_lines.append("- new app/DMG verification: not attempted")
    lines.extend(old_lines)
    lines.extend(new_lines)
    accept_lines, accept_ok = _accept_lines(payloads.get("accept_key"))
    if outcomes.get("accept_key") in (None, "skipped"):
        accept_ok = False
        accept_lines.append("- Developer ID Keychain probe acceptance: not attempted")
    lines.extend(accept_lines)
    archive_lines, archive_ok = _archive_lines(payloads.get("archive"))
    if outcomes.get("archive") in (None, "skipped"):
        archive_ok = False
        archive_lines.append("- sealed archive/manual/external exit-23 trial: not attempted")
    lines.extend(archive_lines)
    lines.extend([
        "",
        "- scope: Gatekeeper and TCC were not modified; no Team ID, subject, "
        "secret, digest, or raw tool output is shown.",
        "- non-claims: no release, deployment, publication, upload of signed "
        "output, environment mutation, approval, or dispatch is performed.",
    ])
    passed = seal_ok and old_ok and new_ok and accept_ok and archive_ok
    lines.append(f"- Overall: {'passed' if passed else 'not proven'}")
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verify-old")
    parser.add_argument("--verify-new")
    parser.add_argument("--accept-key")
    parser.add_argument("--archive")
    parser.add_argument("--seal-outcome", default="")
    parser.add_argument("--verify-old-outcome", default="")
    parser.add_argument("--verify-new-outcome", default="")
    parser.add_argument("--accept-key-outcome", default="")
    parser.add_argument("--archive-outcome", default="")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    payloads = {
        "verify_old": _load(args.verify_old),
        "verify_new": _load(args.verify_new),
        "accept_key": _load(args.accept_key),
        "archive": _load(args.archive),
    }
    outcomes = {
        "seal": args.seal_outcome,
        "verify_old": args.verify_old_outcome,
        "verify_new": args.verify_new_outcome,
        "accept_key": args.accept_key_outcome,
        "archive": args.archive_outcome,
    }
    print(render(payloads, outcomes), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())