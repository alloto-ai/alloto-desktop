#!/usr/bin/env python3
"""Trusted dependency-input ledger derivation (inert).

This is the #36 A2 dependency-only work package.  It derives the exact package
identities and scoped origins of the reviewed ``5c2d40d`` ``Cargo.lock``.  The
lock bytes must match ``REVIEWED_LOCK_SHA256``; there is no candidate input,
URL, path, flag, or environment opt-in.  A different lock is rejected: any
delta needs a separately reviewed exact-SHA ledger.

This module deliberately does not prepare a fixture, freeze files, fetch,
build, or run a cache.  Real fetched-cache and build verification will be
integrated separately once a proven runner exists.  The command-line entry
point only refuses (exit ``2``); its side-effect-free helpers are exercised by
synthetic tests.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

EXIT_REFUSED = 2

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
REVIEWED_LOCK_PATH = REPO_ROOT / "Cargo.lock"

# The bytes and package set of the reviewed 5c2d40d Cargo.lock.  This pin is
# the whole baseline: a different lock is not "close enough", it is untrusted.
REVIEWED_LOCK_SHA256 = (
    "4773def655a0a67b3dd2ef7e14b1f54540ea3d027ea43f1492ee4e4859f3574f"
)
REVIEWED_LOCK_FORMAT = 4

# Explicitly scoped origins.  Every package source in the reviewed lock must
# match exactly one of these; an unknown registry, Git URL, revision, query
# parameter, or path package is rejected rather than expanded.
REGISTRY_ORIGIN = "registry+https://github.com/rust-lang/crates.io-index"
GIT_ORIGIN_URL = "https://github.com/zed-industries/gpui"
GIT_ORIGIN_REV = "531fd5df2f7fb9c6f8406f885c5254dfa5755ba9"
WORKSPACE_PACKAGES = {
    ("alloto-core", "0.1.0"),
    ("alloto-credentials", "0.1.0"),
    ("alloto-desktop", "0.1.0"),
}
REVIEWED_COUNTS = {"packages": 659, "registry": 638, "git": 18, "workspace": 3}
# Digest of the canonical ledger body (all fields except ``ledger_sha256``).
REVIEWED_LEDGER_SHA256 = (
    "4800c3824a1c0eb1afe39827f0d35a63ad14dcc641d44b5b8989f7b3514cd482"
)

REFUSAL = {
    "kind": "d1-dependency-inputs",
    "status": "refused",
    "stage": "hosted-readiness",
    "reason": (
        "IMPLEMENTER_BLOCKED: ledger derivation is offline-only; fetched-cache, "
        "build, cleanup and actual cancellation are unproved"
    ),
    "provenance": {"candidate_code_executed": False},
    "trusted_ledger": {
        "status": "derived-offline-only",
        "delta": "rejected; a separately reviewed exact-SHA ledger is required",
    },
    "fixture_preparation": {"status": "not-implemented"},
    "hosted_fetch": {"status": "unproved"},
    "alloto_dependency_closure": {"status": "unproved"},
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SCALAR_KEYS = {"name", "version", "source", "checksum"}


class LedgerRejected(RuntimeError):
    """The lock is not the reviewed trusted baseline."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _unquote(value: str) -> str:
    if len(value) < 2 or value[0] != '"' or value[-1] != '"':
        raise LedgerRejected("Cargo.lock value is not a quoted string")
    inner = value[1:-1]
    if '"' in inner or "\\" in inner:
        raise LedgerRejected("Cargo.lock string has an unsupported escape")
    return inner


def parse_lock_document(text: str) -> tuple[int, list[dict]]:
    """Parse the reviewed Cargo.lock subset strictly, without tomllib.

    The hosted image's Python may not have ``tomllib``.  Cargo writes only
    quoted scalar fields and a quoted dependency array, so a strict line parser
    is sufficient; any different syntax fails closed.
    """
    packages: list[dict] = []
    format_version: int | None = None
    current: dict | None = None
    seen: set[str] = set()
    collecting: bool | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {"dependencies": []}
            seen = set()
            collecting = None
            continue
        if current is None:
            if format_version is None and line.startswith("version = "):
                value = line.split("=", 1)[1].strip()
                if not value.isdigit():
                    raise LedgerRejected("Cargo.lock format version is not an integer")
                format_version = int(value)
                continue
            raise LedgerRejected("Cargo.lock has an unexpected preamble row")
        if collecting is not None:
            if line == "]":
                collecting = None
                continue
            item = line[:-1] if line.endswith(",") else line
            current["dependencies"].append(_unquote(item.strip()))
            continue
        if line.startswith("dependencies = ["):
            if "dependencies" in seen:
                raise LedgerRejected("Cargo.lock repeats a dependencies field")
            seen.add("dependencies")
            rest = line[len("dependencies = [") :].strip()
            if rest == "]":
                collecting = None
            elif rest:
                raise LedgerRejected("Cargo.lock has an unexpected dependencies row")
            else:
                collecting = True
            continue
        if "=" not in line:
            raise LedgerRejected("Cargo.lock has an unexpected row")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if key not in _SCALAR_KEYS:
            raise LedgerRejected(f"Cargo.lock has an unexpected field: {key}")
        if key in seen:
            raise LedgerRejected(f"Cargo.lock repeats a field: {key}")
        seen.add(key)
        current[key] = _unquote(value)
    if current is not None:
        packages.append(current)
    if format_version != REVIEWED_LOCK_FORMAT:
        raise LedgerRejected("Cargo.lock format is not the reviewed lock format")
    if not packages:
        raise LedgerRejected("Cargo.lock has no packages")
    return format_version, packages


def _scope_git_commit(source: str) -> str:
    rest = source[len("git+") :]
    if rest.count("#") != 1:
        raise LedgerRejected("Git dependency source has no single commit fragment")
    base, fragment = rest.split("#", 1)
    if fragment != GIT_ORIGIN_REV:
        raise LedgerRejected("Git dependency commit is not the reviewed revision")
    url, separator, query = base.partition("?")
    if not separator or url != GIT_ORIGIN_URL:
        raise LedgerRejected("Git dependency URL is not the reviewed origin")
    if query.count("&") != 0:
        raise LedgerRejected("Git dependency has an unexpected query parameter")
    key, equals, value = query.partition("=")
    if not equals or key != "rev" or value != GIT_ORIGIN_REV:
        raise LedgerRejected("Git dependency is not pinned to the reviewed revision")
    return fragment


def _scope_package(entry: dict) -> dict:
    name = entry.get("name")
    version = entry.get("version")
    if not isinstance(name, str) or not name or not isinstance(version, str):
        raise LedgerRejected("Cargo.lock package is missing its name or version")
    source = entry.get("source")
    checksum = entry.get("checksum")
    dependencies = sorted(entry.get("dependencies", []))
    if source is None:
        if checksum is not None:
            raise LedgerRejected("path package unexpectedly carries a checksum")
        if (name, version) not in WORKSPACE_PACKAGES:
            raise LedgerRejected(f"unscoped path package: {name} {version}")
        return {
            "name": name,
            "version": version,
            "kind": "workspace",
            "source": None,
            "checksum": None,
            "commit": None,
            "dependencies": dependencies,
        }
    if source == REGISTRY_ORIGIN:
        if not isinstance(checksum, str) or not _HEX64.match(checksum):
            raise LedgerRejected(f"registry package has no reviewed checksum: {name}")
        return {
            "name": name,
            "version": version,
            "kind": "registry",
            "source": REGISTRY_ORIGIN,
            "checksum": checksum,
            "commit": None,
            "dependencies": dependencies,
        }
    if source.startswith("git+"):
        if checksum is not None:
            raise LedgerRejected("Git package unexpectedly carries a checksum")
        commit = _scope_git_commit(source)
        return {
            "name": name,
            "version": version,
            "kind": "git",
            "source": f"git+{GIT_ORIGIN_URL}?rev={GIT_ORIGIN_REV}#{commit}",
            "checksum": None,
            "commit": commit,
            "dependencies": dependencies,
        }
    raise LedgerRejected(f"unscoped dependency origin: {source}")


def canonical_ledger_bytes(ledger: dict) -> bytes:
    return json.dumps(
        ledger, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def ledger_digest(ledger: dict) -> str:
    body = {key: value for key, value in ledger.items() if key != "ledger_sha256"}
    return sha256_bytes(canonical_ledger_bytes(body))


def derive_trusted_ledger(lock_bytes: bytes) -> dict:
    """Derive the ledger only from the exact reviewed lock bytes.

    Any other lock first fails the SHA-256 pin.  There is deliberately no
    parameter to accept a delta; a new lock requires a separately reviewed
    exact-SHA ledger before a later change can extend this baseline.
    """
    actual = sha256_bytes(lock_bytes)
    if actual != REVIEWED_LOCK_SHA256:
        raise LedgerRejected(
            "Cargo.lock is not the reviewed 5c2d40d baseline; any change "
            "requires a separately reviewed exact-SHA ledger"
        )
    try:
        text = lock_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LedgerRejected("Cargo.lock is not UTF-8") from exc
    _, packages = parse_lock_document(text)
    entries = [_scope_package(entry) for entry in packages]
    identities: set[tuple] = set()
    for entry in entries:
        identity = (entry["name"], entry["version"], entry["source"])
        if identity in identities:
            raise LedgerRejected("Cargo.lock repeats a package identity")
        identities.add(identity)
    entries.sort(
        key=lambda entry: (
            entry["name"],
            entry["version"],
            entry["source"] or "",
            entry["checksum"] or "",
            entry["commit"] or "",
        )
    )
    counts = {
        "packages": len(entries),
        "registry": sum(entry["kind"] == "registry" for entry in entries),
        "git": sum(entry["kind"] == "git" for entry in entries),
        "workspace": sum(entry["kind"] == "workspace" for entry in entries),
    }
    ledger = {
        "schema": 1,
        "lock_sha256": actual,
        "origins": {
            "registry": [REGISTRY_ORIGIN],
            "git": [{"url": GIT_ORIGIN_URL, "rev": GIT_ORIGIN_REV}],
            "workspace": [
                {"name": name, "version": version}
                for name, version in sorted(WORKSPACE_PACKAGES)
            ],
        },
        "counts": counts,
        "packages": entries,
    }
    ledger["ledger_sha256"] = ledger_digest(ledger)
    return ledger


def derive_reviewed_ledger() -> dict:
    """Read the fixed reviewed lock path; a changed working file is rejected."""
    return derive_trusted_ledger(REVIEWED_LOCK_PATH.read_bytes())


def main(argv: list[str] | None = None) -> int:
    """Refuse every launch; this module is not a hosted or candidate runner."""
    # No argument parsing, file open, network call, or subprocess is reachable
    # from the CLI.  Even --help and plausible enable flags refuse.
    print(json.dumps(REFUSAL, sort_keys=True))
    return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))