#!/usr/bin/env python3
"""Honest, independent post-seal status report for the signing workflow.

The workflow appends this fixed Markdown to the step summary. It reads only the
JSON receipts produced in the same job and prints independent statuses, never
raw tool output, a certificate subject, a Team ID, a secret, a digest, or an
absolute path. The two top-level retention aggregates are re-derived from their
per-phase unchanged-file digest and real PID-bound window records rather than
trusted on status alone; OCR is reported descriptively and never gates. The
summary makes no Settings-UI claim. A disabled/indeterminate Gatekeeper, a
missing receipt, a partial lane, or a step without an explicit success is never
a pass. `--verdict` writes that redacted verdict and `--check-verdict`
fails unless it is exactly `passed`, so the final job cannot rely on a
zero-exit trial alone. `--archive-retention` applies that same shared aggregate
update/retention predicate to a real unsigned build-pair archive-trial result and
requires its explicit ``transient-test-signing`` provenance, rejecting a sealed
or missing evidence mode.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SAFE_DETAIL = re.compile(r"[a-z][a-z0-9_]{0,63}")
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"\d+\.\d+\.\d+")
CHECK_ORDER = ("handoff", "append_only", "codesign", "keychain", "probes",
               "teardown")
ARCHIVE_RETENTION_WINDOWS = {
    "success_old_bootstrap": "seeded",
    "success_new_apply": "preserved",
    "failure_old_bootstrap": "seeded",
    "failure_restored_old": "preserved",
}
OVERLAY_RETENTION_WINDOWS = {
    "manual_overlay_old_bootstrap": "seeded",
    "manual_overlay_new_apply": "preserved",
}
VERDICT_KIND = "alloto-macos-signing-acceptance-verdict"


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


def _verify_lines(label: str, document: dict | None, step_ok: bool) -> tuple[list[str], bool]:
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
    all_ok = step_ok and gate_ok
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
        lines.append(f"- {label} overall: not proven"
                     + ("" if step_ok else " (step did not report success)"))
    else:
        lines.append(f"- {label} overall: passed")
    return lines, all_ok


def _accept_lines(document: dict | None, step_ok: bool) -> tuple[list[str], bool]:
    if not isinstance(document, dict):
        return ["- Developer ID Keychain probe acceptance: not proven (missing)"], False
    status = _text(document, "status")
    checks = document.get("checks")
    all_ok = step_ok and status == "passed"
    detail = (status or "missing status") if step_ok else "step did not report success"
    lines = [f"- Developer ID Keychain probe acceptance: "
             f"{'passed' if all_ok else 'not proven'}"
             + ("" if all_ok else f" ({detail})")]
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


def _digest(value) -> str | None:
    return value if isinstance(value, str) and SHA256.fullmatch(value) else None


def _window_opened(record: dict) -> bool:
    """Require the real PID-bound window capture, independent of OCR text."""
    pid = record.get("pid")
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False
    screenshot = record.get("screenshot")
    if not isinstance(screenshot, dict):
        return False
    path = screenshot.get("file")
    if not isinstance(path, str) or not path.startswith("screenshots/"):
        return False
    relative = path[len("screenshots/"):]
    if not relative or "/" in relative or not relative.endswith(".png"):
        return False
    if _digest(screenshot.get("sha256")) is None:
        return False
    size = screenshot.get("bytes")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return False
    dimensions = screenshot.get("dimensions")
    return isinstance(dimensions, str) and bool(dimensions)


def _ocr_state(record: dict) -> str:
    """Record OCR descriptively; it is never the retention pass condition."""
    ocr = record.get("ocr")
    verdict = ocr.get("verdict") if isinstance(ocr, dict) else None
    return (f"OCR={verdict}"
            if verdict in ("proven", "unproven", "contradicted")
            else "OCR=unknown")


def _retention_line(label: str, aggregate, expected: dict[str, str]
                    ) -> tuple[str, bool]:
    """Re-derive one top-level aggregate from its independent phase witnesses.

    The aggregate status and booleans are not trusted on their own. Settings
    retention passes only when every expected window has the unchanged seed
    file digest and a real PID-bound window capture that opened. The OCR
    verdict is recorded descriptively but never gates the pass. Bootstrap
    retains the seed; the final window must preserve it and prove scoped
    cleanup afterward. A missing or malformed digest, window, or lifecycle is
    unknown evidence and therefore is not a pass.
    """
    if not isinstance(aggregate, dict):
        return f"- {label}: not proven (missing aggregate)", False
    status = _text(aggregate, "status")
    seed = _digest(aggregate.get("seed_sha256"))
    windows = aggregate.get("windows")
    if (status not in ("proven", "unproven") or seed is None
            or not isinstance(windows, dict) or set(windows) != set(expected)):
        return f"- {label}: not proven", False
    ocr_states: list[str] = []
    for name, lifecycle in expected.items():
        record = windows.get(name)
        if not isinstance(record, dict):
            return f"- {label}: not proven", False
        if _text(record, "status") not in ("proven", "unproven"):
            return f"- {label}: not proven", False
        if (record.get("seed_sha256") != seed
                or record.get("file_sha256") != seed
                or _digest(record.get("seed_sha256")) is None
                or record.get("file_unchanged") is not True):
            return f"- {label}: not proven", False
        if not _window_opened(record):
            return f"- {label}: not proven", False
        if record.get("lifecycle") != lifecycle:
            return f"- {label}: not proven", False
        if lifecycle == "seeded":
            if (record.get("retained_for_next_phase") is not True
                    or record.get("cleanup_absent") is not False):
                return f"- {label}: not proven", False
        elif record.get("cleanup_absent") is not True:
            return f"- {label}: not proven", False
        ocr_states.append(_ocr_state(record))
    detail = "settings digest preserved; window opened; " + ", ".join(ocr_states)
    return f"- {label}: proven ({detail})", True


def _update_evidence(document: dict) -> tuple[dict, bool]:
    """Derive the shared apply/restore/overlay/retention evidence.

    Both the sealed signed report and the transient unsigned rehearsal use this
    exact predicate. It never trusts a status or boolean on its own: the apply
    lane must be ready at a plain version, the fail lane must restore the old
    version after the controlled exit-23 fault with no failed window left open,
    the manual overlay must be the same-path reviewed DMG labelled independent
    of archive staging and Developer ID, and both retention aggregates must keep
    the unchanged seed digest at every real PID-bound window. OCR is recorded
    descriptively. Callers add their own signed-only or provenance-only checks
    conjunctively.
    """
    lanes = document.get("lanes") if isinstance(document.get("lanes"), dict) else {}
    success = lanes.get("success") if isinstance(lanes.get("success"), dict) else {}
    apply_record = success.get("apply") if isinstance(success.get("apply"), dict) else {}
    apply_status = _text(apply_record, "status")
    apply_version = _version(apply_record.get("verified_version"))
    apply_ok = apply_status == "ready" and apply_version is not None

    failure = lanes.get("failure") if isinstance(lanes.get("failure"), dict) else {}
    fail_record = failure.get("fail") if isinstance(failure.get("fail"), dict) else {}
    fail_status = _text(fail_record, "status")
    controlled = fail_record.get("controlled_failure")
    controlled = controlled if isinstance(controlled, dict) else {}
    exit_code = controlled.get("exit_code")
    exit_ok = exit_code == 23 and not isinstance(exit_code, bool)
    window_ok = controlled.get("window_after_failure") == "absent"
    fail_ok = fail_status == "restored" and exit_ok and window_ok

    overlay = lanes.get("manual_overlay") \
        if isinstance(lanes.get("manual_overlay"), dict) else {}
    overlay_apply = overlay.get("apply") if isinstance(overlay.get("apply"), dict) else {}
    overlay_status = _text(overlay_apply, "status")
    overlay_version = _version(overlay_apply.get("verified_version"))
    labels_ok = (
        overlay.get("independent") is True
        and overlay.get("archive_staging") is False
        and overlay.get("developer_id") is False
        and overlay.get("signed_evidence") is False
    )
    overlay_ok = (
        overlay_status == "ready" and overlay_version is not None
        and overlay.get("same_path") is True and labels_ok
    )

    retention_line, retention_ok = _retention_line(
        "retention", document.get("retention"), ARCHIVE_RETENTION_WINDOWS
    )
    overlay_line, overlay_retention_ok = _retention_line(
        "manual overlay retention", document.get("manual_overlay_retention"),
        OVERLAY_RETENTION_WINDOWS,
    )

    status_ok = _text(document, "status") == "ready"
    ok = (
        status_ok and apply_ok and fail_ok and overlay_ok
        and retention_ok and overlay_retention_ok
    )
    return {
        "status_ok": status_ok,
        "apply_status": apply_status,
        "apply_version": apply_version,
        "apply_ok": apply_ok,
        "fail_status": fail_status,
        "controlled": controlled,
        "exit_ok": exit_ok,
        "window_ok": window_ok,
        "fail_ok": fail_ok,
        "overlay_status": overlay_status,
        "overlay_version": overlay_version,
        "labels_ok": labels_ok,
        "overlay_ok": overlay_ok,
        "retention_line": retention_line,
        "overlay_line": overlay_line,
        "retention_ok": retention_ok,
        "overlay_retention_ok": overlay_retention_ok,
    }, ok


def _archive_lines(document: dict | None, step_ok: bool) -> tuple[list[str], bool]:
    if not isinstance(document, dict):
        return ["- sealed archive/manual/external exit-23 trial: not proven (missing)"], False
    facts, shared_ok = _update_evidence(document)
    sealed = document.get("sealed_artifact_evidence") is True
    controlled = facts["controlled"]
    external = controlled.get("external_launcher_fault") is True
    intact = controlled.get("signed_artifact_intact") is True
    crash = controlled.get("product_crash") is True
    signed_ok = sealed and external and intact and not crash
    all_ok = step_ok and shared_ok and signed_ok
    lines = [f"- sealed archive/manual/external exit-23 trial: "
             f"{'ready' if all_ok else 'not proven'}"
             + ("" if step_ok else " (step did not report success)")]
    lines.append(
        f"- archive success lane: {facts['apply_status'] or 'not proven'}"
        + (f" (version {facts['apply_version']})" if facts["apply_version"] else "")
    )
    lines.append(f"- archive failure lane: {facts['fail_status'] or 'not proven'}")
    lines.append(
        f"- controlled exit code: {'23 (proven)' if facts['exit_ok'] else 'not proven'}"
    )
    lines.append(
        f"- window after failure: {'absent (proven)' if facts['window_ok'] else 'not proven'}"
    )
    lines.append(f"- external launcher exit 23: {'proven' if external else 'not proven'}")
    lines.append(f"- signed bundle intact: {'proven' if intact else 'not proven'}")
    lines.append(f"- product crash: {'reported' if crash else 'not reported'}")
    lines.append(
        f"- manual overlay lane: {facts['overlay_status'] or 'not proven'}"
        + (f" (same path, version {facts['overlay_version']})"
           if facts["overlay_ok"] and facts["overlay_version"] else "")
    )
    lines.append(facts["retention_line"])
    lines.append(facts["overlay_line"])
    if not all_ok:
        lines.append("- sealed archive/manual/external exit-23 trial overall: not proven")
    return lines, all_ok


def archive_retention_verdict(document) -> tuple[str, bool]:
    """Evaluate only the unsigned build-pair update and retention evidence.

    This is the same shared per-window aggregate and apply/restore/overlay
    predicate the signed report uses, applied to the real archive-trial result.
    It explicitly requires ``transient-test-signing`` provenance and rejects a
    sealed or missing evidence mode, so a sealed Developer ID handoff can never
    be counted as an unsigned rehearsal. It makes no Developer ID, Gatekeeper,
    Keychain, sealed-artifact, or notarization claim: it exists so the
    approval-free hosted rehearsal can fail closed on the actual apply, exit-23
    restore, manual overlay, and seeded-preferences witnesses without inventing
    signed inputs.
    """
    heading = "### Archive update/retention verdict (unsigned build-pair rehearsal)"
    if not isinstance(document, dict):
        return f"{heading}\n- update/retention verdict: not proven (missing result)\n", False
    lines = [heading, ""]
    provenance_ok = (
        document.get("evidence_mode") == "transient-test-signing"
        and document.get("sealed_artifact_evidence") is False
    )
    facts, shared_ok = _update_evidence(document)
    ok = provenance_ok and shared_ok
    lines.append(f"- trial status: {_text(document, 'status') or 'not proven'}")
    lines.append(
        f"- provenance: {'transient-test-signing (proven)' if provenance_ok else 'not proven'}"
    )
    lines.append(
        f"- apply lane: {facts['apply_status'] or 'not proven'}"
        + (f" (version {facts['apply_version']})" if facts["apply_version"] else "")
    )
    lines.append(f"- failure lane: {facts['fail_status'] or 'not proven'}")
    lines.append(
        f"- controlled exit code: {'23 (proven)' if facts['exit_ok'] else 'not proven'}"
    )
    lines.append(
        f"- window after failure: {'absent (proven)' if facts['window_ok'] else 'not proven'}"
    )
    lines.append(
        f"- manual overlay lane: {facts['overlay_status'] or 'not proven'}"
        + (f" (same path, version {facts['overlay_version']})"
           if facts["overlay_status"] == "ready" and facts["overlay_version"] else "")
    )
    lines.append(facts["retention_line"])
    lines.append(facts["overlay_line"])
    lines.append(f"- update/retention verdict: {'passed' if ok else 'not proven'}")
    lines.append(
        "- scope: unsigned build-pair update rehearsal only; no Developer ID, "
        "Gatekeeper, Keychain, notarization, release, deployment, or upload claim."
    )
    return "\n".join(lines) + "\n", ok


def evaluate(payloads: dict, outcomes: dict) -> tuple[str, bool]:
    seal_ok = outcomes.get("seal") == "success"
    lines = [
        "### macOS Developer ID signing evidence (local scratch only)",
        "",
        f"- sealing job: {'completed' if seal_ok else 'not completed'}"
        " (signed output is never uploaded or released)",
    ]
    old_lines, old_ok = _verify_lines(
        "old app/DMG verification", payloads.get("verify_old"),
        outcomes.get("verify_old") == "success",
    )
    new_lines, new_ok = _verify_lines(
        "new app/DMG verification", payloads.get("verify_new"),
        outcomes.get("verify_new") == "success",
    )
    lines.extend(old_lines)
    lines.extend(new_lines)
    accept_lines, accept_ok = _accept_lines(
        payloads.get("accept_key"), outcomes.get("accept_key") == "success",
    )
    lines.extend(accept_lines)
    archive_lines, archive_ok = _archive_lines(
        payloads.get("archive"), outcomes.get("archive") == "success",
    )
    lines.extend(archive_lines)
    lines.extend([
        "",
        "- scope: Gatekeeper and TCC were not modified; no Team ID, subject, "
        "secret, digest, or raw tool output is shown.",
        "- retention scope: seeded preference read-back only; "
        "Settings UI=unproven (not exercised); no Settings UI interaction, "
        "keyboard input, or Accessibility automation is involved.",
        "- non-claims: no release, deployment, publication, upload of signed "
        "output, environment mutation, approval, or dispatch is performed.",
    ])
    passed = seal_ok and old_ok and new_ok and accept_ok and archive_ok
    lines.append(f"- Overall: {'passed' if passed else 'not proven'}")
    return "\n".join(lines) + "\n", passed


def render(payloads: dict, outcomes: dict) -> str:
    return evaluate(payloads, outcomes)[0]


def write_verdict(path, passed: bool) -> bool:
    """Write the redacted pass/not-proven verdict; return the verdict."""
    document = {
        "schema": 1,
        "kind": VERDICT_KIND,
        "status": "passed" if passed else "not_proven",
    }
    target = Path(path)
    target.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8")
    target.chmod(0o600)
    return passed


def check_verdict(path) -> bool:
    document = _load(str(path) if path is not None else None)
    return (
        document is not None
        and set(document) == {"schema", "kind", "status"}
        and document.get("schema") == 1
        and document.get("kind") == VERDICT_KIND
        and document.get("status") == "passed"
    )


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
    parser.add_argument("--verdict",
                        help="write the redacted pass/not-proven verdict here")
    parser.add_argument("--archive-retention",
                        help="fail unless the archive-trial result proves the "
                             "unsigned apply/exit-23/overlay and retention verdict")
    parser.add_argument("--check-verdict",
                        help="fail unless this redacted verdict is exactly passed")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.check_verdict:
        return 0 if check_verdict(args.check_verdict) else 1
    if args.archive_retention:
        text, ok = archive_retention_verdict(_load(args.archive_retention))
        print(text, end="")
        return 0 if ok else 1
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
    text, passed = evaluate(payloads, outcomes)
    print(text, end="")
    if args.verdict:
        write_verdict(args.verdict, passed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
