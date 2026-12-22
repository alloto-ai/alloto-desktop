#!/usr/bin/env python3
"""Verify the Apple seals on one explicit app bundle and one explicit DMG.

This runs in the signing job only after the signing secrets and keychain are
torn down. It is a read-only observer: it never signs, staples, mounts,
launches, installs, compiles, changes a Gatekeeper setting, reads a credential,
or opens a product/test endpoint. The only processes it starts are the fixed
system tools below, with the supplied paths as their only file arguments. They
get a fixed PATH and ``LC_ALL=C``; toolchain and DYLD overrides are not
inherited.

Python 3.9+ standard library only. No package install or build is required.

Usage:
    python3 -B scripts/release/macos-signing/verify.py \\
      --app /absolute/Alloto.app --dmg /absolute/Alloto.dmg

A verification attempt prints exactly one JSON object on stdout. Native
stdout/stderr is captured and reduced to the fixed categories below;
certificate subjects, Team IDs, paths, and raw stderr are never printed.

    {
      "schema": 1,
      "kind": "alloto-macos-apple-seal-verify",
      "status": "passed" | "failed",
      "gatekeeper": {
        "status": "enabled" | "disabled" | "indeterminate" | "unavailable",
        "detail": "assessments_enabled" | "assessments_disabled" |
                  "unrecognized_status" | "command_error" | "timed_out"
      },
      "app": {
        "signature": {
          "status": "passed" | "failed" | "unavailable",
          "detail": "verified" | "signature_rejected" |
                    "command_error" | "timed_out"
        },
        "staple": {
          "status": "passed" | "failed" | "unavailable",
          "detail": "ticket_valid" | "ticket_missing_or_invalid" |
                    "command_error" | "timed_out"
        },
        "assessment": {
          "status": "passed" | "failed" | "unavailable",
          "detail": "notarized_developer_id" | "assessment_rejected" |
                    "source_not_notarized_developer_id" |
                    "gatekeeper_disabled" | "gatekeeper_indeterminate" |
                    "gatekeeper_unavailable" | "command_error" | "timed_out"
        }
      },
      "dmg": {
        "signature": { ... same shape as app.signature ... },
        "staple": { ... same shape as app.staple ... }
      }
    }

Only an app assessment from an unambiguously active Gatekeeper and a zero-exit
``spctl --assess --verbose --type execute`` whose sole source line is exactly
``source=Notarized Developer ID`` counts as ``notarized_developer_id``. A
stapled ticket is reported separately and never implies a passing assessment.
The DMG is checked for signature and staple only; no DMG assessment runs.
Disabled or indeterminate Gatekeeper is unavailable/nonpass and is not changed.

``--help``/``-h`` prints only the fixed usage line and exits 0.

Exit status for a verification attempt: 0 only when the top-level status is
``passed``; 1 when any independent check is failed/unavailable; 2 for a refused
invocation or input.
A refusal still prints one JSON object with a fixed ``error`` category:
``invalid_arguments``, ``invalid_app_path``, or ``invalid_dmg_path``. An
unexpected internal failure prints ``internal_error`` and exits 1.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys

SCHEMA = 1
KIND = "alloto-macos-apple-seal-verify"
CODESIGN = "/usr/bin/codesign"
XCRUN = "/usr/bin/xcrun"
SPCTL = "/usr/sbin/spctl"
TIMEOUT_SECONDS = 180
USAGE = "usage: verify.py --app /absolute/Alloto.app --dmg /absolute/Alloto.dmg"


def _result(status: str, detail: str) -> dict:
    return {"status": status, "detail": detail}


def _environment() -> dict:
    # Keep toolchain and DYLD overrides out of the fixed system tools.
    env = {"LC_ALL": "C", "PATH": "/usr/bin:/bin:/usr/sbin:/sbin"}
    for name in ("HOME", "TMPDIR"):
        value = os.environ.get(name)
        if value:
            env[name] = value
    return env


def _native(argv: list) -> tuple:
    """Capture one fixed native command; never let its output reach stdout."""
    try:
        completed = subprocess.run(
            argv,
            capture_output=True,
            timeout=TIMEOUT_SECONDS,
            env=_environment(),
            shell=False,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "timed_out"
    except (OSError, subprocess.SubprocessError):
        return None, "command_error"
    return completed, None


def _text(data) -> str:
    if isinstance(data, bytes):
        return data.decode("utf-8", "replace")
    return str(data or "")


def _signature(path: str) -> dict:
    completed, error = _native([CODESIGN, "--verify", "--strict", path])
    if error is not None:
        return _result("unavailable", error)
    if completed.returncode == 0:
        return _result("passed", "verified")
    return _result("failed", "signature_rejected")


def _staple(path: str) -> dict:
    completed, error = _native([XCRUN, "stapler", "validate", path])
    if error is not None:
        return _result("unavailable", error)
    if completed.returncode == 0:
        return _result("passed", "ticket_valid")
    return _result("failed", "ticket_missing_or_invalid")


def _gatekeeper() -> dict:
    completed, error = _native([SPCTL, "--status"])
    if error is not None:
        return _result("unavailable", error)
    text = _text(completed.stdout).strip()
    if completed.returncode == 0 and text == "assessments enabled":
        return _result("enabled", "assessments_enabled")
    if text == "assessments disabled":
        return _result("disabled", "assessments_disabled")
    return _result("indeterminate", "unrecognized_status")


def _has_exact_notarized_source(completed) -> bool:
    text = _text(completed.stdout) + "\n" + _text(completed.stderr)
    sources = [
        line.strip()
        for line in text.splitlines()
        if line.strip().startswith("source=")
    ]
    return sources == ["source=Notarized Developer ID"]


def _assessment(app: str, gatekeeper: dict) -> dict:
    if gatekeeper["status"] != "enabled":
        detail = {
            "disabled": "gatekeeper_disabled",
            "indeterminate": "gatekeeper_indeterminate",
            "unavailable": "gatekeeper_unavailable",
        }.get(gatekeeper["status"], "gatekeeper_indeterminate")
        return _result("unavailable", detail)
    completed, error = _native(
        [SPCTL, "--assess", "--verbose", "--type", "execute", app]
    )
    if error is not None:
        return _result("unavailable", error)
    if completed.returncode != 0:
        return _result("failed", "assessment_rejected")
    if _has_exact_notarized_source(completed):
        return _result("passed", "notarized_developer_id")
    return _result("failed", "source_not_notarized_developer_id")


def verify(app: str, dmg: str) -> dict:
    gatekeeper = _gatekeeper()
    app_checks = {"signature": _signature(app), "staple": _staple(app)}
    dmg_checks = {"signature": _signature(dmg), "staple": _staple(dmg)}
    app_checks["assessment"] = _assessment(app, gatekeeper)
    checks = (
        app_checks["signature"],
        app_checks["staple"],
        app_checks["assessment"],
        dmg_checks["signature"],
        dmg_checks["staple"],
    )
    status = "passed" if all(check["status"] == "passed" for check in checks) else "failed"
    return {
        "schema": SCHEMA,
        "kind": KIND,
        "status": status,
        "gatekeeper": gatekeeper,
        "app": app_checks,
        "dmg": dmg_checks,
    }


def _valid_path(value, suffix: str, directory: bool) -> bool:
    if not isinstance(value, str) or not os.path.isabs(value):
        return False
    if value != os.path.normpath(value):
        return False
    # A newline in a path could forge a line in a native tool's output.
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        return False
    if not os.path.basename(value).endswith(suffix):
        return False
    try:
        mode = os.lstat(value).st_mode
    except OSError:
        return False
    if stat.S_ISLNK(mode):
        return False
    return stat.S_ISDIR(mode) if directory else stat.S_ISREG(mode)


def _parse(argv: list):
    if argv in (["-h"], ["--help"]):
        return None
    values = {}
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag not in ("--app", "--dmg") or flag in values or index + 1 >= len(argv):
            return "invalid_arguments"
        values[flag] = argv[index + 1]
        index += 2
    if set(values) != {"--app", "--dmg"}:
        return "invalid_arguments"
    return values["--app"], values["--dmg"]


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _error(category: str) -> dict:
    return {"schema": SCHEMA, "kind": KIND, "status": "failed", "error": category}


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    parsed = _parse(args)
    if parsed is None:
        print(USAGE)
        return 0
    if isinstance(parsed, str):
        _emit(_error(parsed))
        return 2
    app, dmg = parsed
    try:
        if not _valid_path(app, ".app", True):
            _emit(_error("invalid_app_path"))
            return 2
        if not _valid_path(dmg, ".dmg", False):
            _emit(_error("invalid_dmg_path"))
            return 2
        result = verify(app, dmg)
    except Exception:
        _emit(_error("internal_error"))
        return 1
    _emit(result)
    return 0 if result["status"] == "passed" else 1


if __name__ == "__main__":
    sys.exit(main())
