#!/usr/bin/env python3
"""Validate the emitted client-verification artifact.

The workflow calls this after collection and before upload. It checks the real
emitted structure: the manual matrix lives under ``clients[*].manual_verification
.rows``, not at the top level. A validation failure exits ``2`` and uploads
nothing.

This script reads only ``report.md`` and ``observations.json`` in ``--out``. It
appends the report to ``GITHUB_STEP_SUMMARY`` only after both files pass
validation. It does not execute a client, read a config, or open any evidence
attachment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import verify

DECLARED_PREFIXES = (
    "~/",
    "%USERPROFILE%",
    "%APPDATA%",
    "%LOCALAPPDATA%",
    "/Applications/",
)


class ValidationError(RuntimeError):
    """The emitted artifact does not match the slice-2 contract."""


def _fail(code: str) -> None:
    raise ValidationError(code)


def _require(condition: bool, code: str) -> None:
    if not condition:
        _fail(code)


def _validate_item(item_name: str, item: Any) -> str:
    _require(isinstance(item, dict), "manual_item_invalid")
    status = item.get("status")
    _require(status in verify.ITEM_STATUSES, "manual_item_status_invalid")
    if status == "pending_manual":
        _require(
            item.get("reason") in verify.PENDING_REASONS,
            "manual_item_reason_invalid",
        )
        return status

    _require(
        item.get("assertion") == "manual_report",
        "manual_item_assertion_invalid",
    )
    _require(item.get("reported_by") == "manual", "manual_item_reporter_invalid")
    evidence = item.get("evidence")
    _require(
        evidence in verify.EVIDENCE_BY_ITEM[item_name],
        "manual_item_evidence_invalid",
    )
    if item_name == "version":
        _require(isinstance(item.get("value"), str), "manual_version_invalid")
        _require(
            item.get("source") in verify.OBSERVATION_SOURCES,
            "manual_version_source_invalid",
        )
        _require(
            verify.PUBLIC_RELEASE_VERSION_RE.fullmatch(item["value"]) is not None,
            "manual_version_invalid",
        )
        _require(
            item["evidence"]
            == verify.VERSION_SOURCE_EVIDENCE[item["source"]],
            "manual_version_evidence_mismatch",
        )
    elif item_name == "config_path":
        declared = item.get("declared")
        _require(isinstance(declared, str), "manual_path_invalid")
        _require(
            declared.startswith(DECLARED_PREFIXES), "manual_path_invalid"
        )
        _require(
            isinstance(item.get("matches_declared"), bool), "manual_path_invalid"
        )
    elif item_name == "config_read":
        _require(isinstance(item.get("read"), bool), "manual_read_invalid")
    elif item_name == "restart":
        _require(isinstance(item.get("needed"), bool), "manual_restart_invalid")
        _require(
            item.get("mode") in verify.RESTART_MODES, "manual_restart_invalid"
        )
        expected = "restart-prompt" if item["needed"] else "no-restart-observed"
        _require(
            item["evidence"] == expected, "manual_restart_evidence_mismatch"
        )
    elif item_name == "session_visibility_after_switch_back":
        _require(
            isinstance(item.get("visible_after_switch_back"), bool),
            "manual_session_invalid",
        )
    return status


def _validate_row(row: Any, platform: str, client_kind: str) -> tuple[str, str]:
    _require(isinstance(row, dict), "manual_row_invalid")
    _require(row.get("platform") == platform, "manual_row_platform_mismatch")
    scope = row.get("scope")
    _require(scope in ("native", "wsl"), "manual_row_scope_invalid")
    if scope == "wsl":
        _require(
            platform == "windows" and client_kind == "cli",
            "manual_row_scope_invalid",
        )
    status = row.get("status")
    _require(status in verify.ROW_STATUSES, "manual_row_status_invalid")

    items = row.get("items")
    _require(isinstance(items, dict), "manual_row_items_missing")
    _require(set(items) == set(verify.MANUAL_ITEMS), "manual_row_items_invalid")

    statuses = []
    for item_name in verify.MANUAL_ITEMS:
        item = items[item_name]
        item_status = _validate_item(item_name, item)
        if item_name == "gateway_request":
            _require(
                item_status == "pending_manual",
                "manual_gateway_must_stay_pending",
            )
            _require(
                item.get("reason")
                in ("requires_paid_request", "requires_wsl_distribution"),
                "manual_gateway_reason_invalid",
            )
        if item_name == "config_path" and item_status == "reported":
            declared = item["declared"]
            if scope == "wsl":
                _require(
                    declared.startswith("~/"),
                    "manual_wsl_path_not_scoped",
                )
            else:
                expected_prefix = "~/" if platform == "macos" else "%"
                _require(
                    declared.startswith(expected_prefix),
                    "manual_path_scope_mismatch",
                )
        statuses.append(item_status)

    if all(value == "reported" for value in statuses):
        expected = "reported"
    elif any(value == "reported" for value in statuses):
        expected = "partially_reported"
    else:
        expected = "pending_manual"
    _require(status == expected, "manual_row_status_mismatch")
    if expected == "pending_manual":
        _require(row.get("assertion") is None, "manual_row_assertion_invalid")
        _require(row.get("checked_by") is None, "manual_row_reporter_invalid")
    else:
        _require(
            row.get("assertion") == "manual_report",
            "manual_row_assertion_invalid",
        )
        _require(row.get("checked_by") == "manual", "manual_row_reporter_invalid")
    return status, scope


def validate_document(doc: Any) -> tuple[int, int, int]:
    _require(isinstance(doc, dict), "document_invalid")
    _require(doc.get("slice") == 2, "document_slice_invalid")
    runner = doc.get("runner")
    _require(isinstance(runner, dict), "runner_missing")
    platform = runner.get("platform")
    _require(platform in ("macos", "windows"), "runner_platform_invalid")

    safety = doc.get("safety")
    _require(isinstance(safety, dict), "safety_missing")
    for flag, value in safety.items():
        _require(value is False, f"safety_flag_{flag}")

    top = doc.get("manual_verification")
    _require(isinstance(top, dict), "manual_summary_missing")
    # The old bug read rows from here. Rows belong to each client.
    _require("rows" not in top, "manual_rows_at_top_level")

    clients = doc.get("clients")
    _require(isinstance(clients, list) and clients, "clients_missing")

    total = reported = pending = 0
    row_count = 0
    for client in clients:
        _require(isinstance(client, dict), "client_invalid")
        kind = client.get("kind")
        _require(kind in ("cli", "desktop", "extension"), "client_kind_invalid")
        matrix = client.get("manual_verification")
        _require(isinstance(matrix, dict), "manual_matrix_missing")
        rows = matrix.get("rows")
        _require(isinstance(rows, list) and rows, "manual_matrix_rows_missing")

        expected_scopes = ["native"]
        if platform == "windows" and kind == "cli":
            expected_scopes.append("wsl")
        _require(
            [row.get("scope") for row in rows if isinstance(row, dict)]
            == expected_scopes,
            "manual_matrix_scopes_invalid",
        )

        row_statuses = []
        for row in rows:
            status, _ = _validate_row(row, platform, kind)
            row_statuses.append(status)
            row_count += 1
            for item in row["items"].values():
                total += 1
                if item["status"] == "reported":
                    reported += 1
                else:
                    pending += 1

        if all(value == "reported" for value in row_statuses):
            expected_matrix = "reported"
        elif any(value in ("reported", "partially_reported") for value in row_statuses):
            expected_matrix = "partially_reported"
        else:
            expected_matrix = "pending_manual"
        _require(matrix.get("status") == expected_matrix, "manual_matrix_status_mismatch")

    summary = doc.get("summary")
    _require(isinstance(summary, dict), "summary_missing")
    _require(summary.get("manual_checks_total") == total, "manual_summary_mismatch")
    _require(
        summary.get("manual_checks_reported") == reported,
        "manual_summary_mismatch",
    )
    _require(
        summary.get("manual_checks_pending") == pending,
        "manual_summary_mismatch",
    )
    _require(top.get("checks_total") == total, "manual_summary_mismatch")
    _require(top.get("checks_reported") == reported, "manual_summary_mismatch")
    _require(top.get("checks_pending") == pending, "manual_summary_mismatch")
    _require(
        summary.get("manual_clients_pending")
        == sum(
            1
            for client in clients
            if client["manual_verification"]["status"] != "reported"
        ),
        "manual_summary_mismatch",
    )
    return len(clients), row_count, reported


def validate_output(
    out_dir: Path, *, summary_path: str | None = None
) -> tuple[int, int, int]:
    report_path = out_dir / "report.md"
    json_path = out_dir / "observations.json"
    try:
        report = report_path.read_text(encoding="utf-8")
        raw = json_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValidationError("output_unreadable") from exc
    _require(bool(report.strip()), "report_empty")
    _require("| 客户端 | 版本 |" in report, "report_matrix_missing")
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValidationError("observations_invalid_json") from exc
    counts = validate_document(doc)
    _require(report == verify.render_markdown(doc), "report_document_mismatch")
    if summary_path:
        try:
            with Path(summary_path).open("a", encoding="utf-8") as handle:
                handle.write(report + "\n")
        except OSError as exc:
            raise ValidationError("summary_write_failed") from exc
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        required=True,
        help="directory containing report.md and observations.json",
    )
    args = parser.parse_args(argv)
    try:
        clients, rows, reported = validate_output(
            Path(args.out), summary_path=os.environ.get("GITHUB_STEP_SUMMARY")
        )
    except ValidationError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("error: validator_failed", file=sys.stderr)
        return 1
    print(
        f"valid: clients={clients} manual_rows={rows} reported={reported} "
        f"pending={rows * len(verify.MANUAL_ITEMS) - reported}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
