#!/usr/bin/env python3
"""Trusted dependency-input ledger and frozen fixture preparation (inert).

This is the #36 A2 dependency-only work package.  It does not fetch, build,
install, create accounts, or dispatch a workflow.  The command-line entry point
always refuses (exit ``2``); only its reviewed, side-effect-free helpers are
exercised by synthetic tests.

Two separable pieces are provided for a later reviewed adoption:

* ``derive_trusted_ledger`` derives the exact dependency identities and scoped
  origins from the reviewed ``5c2d40d`` ``Cargo.lock`` bytes.  The lock's
  SHA-256 must equal ``REVIEWED_LOCK_SHA256``.  There is no candidate input,
  URL, path, flag, or environment opt-in.  A changed lock is rejected: any
  delta needs a separately reviewed exact-SHA ledger before it can be trusted.
* ``prepare_trusted_fixture`` copies the reviewed synthetic fixture, writes the
  rendered manifest/config/lock, creates the fixed local Git input, and freezes
  the source, Git object store, and their ancestors before any fetch.  The
  writable cold cache and target stay separate and empty.  Nothing here runs
  ``cargo``; a later reviewed change wires the frozen result into the A1
  preflight and calls ``verify_before_offline_build`` immediately before the
  locked offline build.

The complete Alloto transitive closure, hosted toolchain provenance, network
fetch, process-tree shutdown, account cleanup, and cancellation remain
unproved.  See ``scripts/tests/README.md``.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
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

# The reviewed synthetic fixture is the exact A1 fixture bytes plus one fixed
# Cargo configuration file.  These hashes were computed from those bytes; a
# changed source, manifest, config, lock template, or Git input is rejected.
FIXTURE_ROOT = HERE / "fixtures" / "dependency-inputs"
FIXTURE_SOURCE_FILES = {
    "Cargo.toml.in": (
        "08e2fd207ae1bb6c1e913a104bcf4e050e8bedd7b754de794c54aa80ef04d34c"
    ),
    "Cargo.lock.in": (
        "70b8cba94c3d7f2cac91c3dc08a5ddd31e34a50288382d2cd2da62bfd4f3d958"
    ),
    "config.toml": (
        "27e569c148b4f8977e5058dcc9179e51cfab9d39e28a4bf0351212d3264d4b74"
    ),
    "src/main.rs": (
        "08c6ea0a8ef58ca4d387f2a11ce39da58e0a26bdb07ee464c123422e5f2ed4fa"
    ),
    "git-dep/Cargo.toml": (
        "f360387f16de38b2853f4a1f76cd8c48f886137f370e9ff8988e7f82cf377f60"
    ),
    "git-dep/src/lib.rs": (
        "063991b0f2a4da3a222b56e845ba9fd3c32083f1b181af99e0d5339755de41c4"
    ),
}
FIXTURE_REGISTRY_NAME = "cfg-if"
FIXTURE_REGISTRY_VERSION = "1.0.0"
FIXTURE_REGISTRY_CHECKSUM = (
    "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"
)
FIXTURE_GIT_NAME = "alloto-preflight-git"
GIT_FIXTURE_COMMIT = "df71bbd10f27845f2e9547c8ef90b61da22e8257"
GIT_FIXTURE_TREE = "91cf1d3f4d0d4a63a01bdfada3c873d72ac95510"

MAX_FIXTURE_BYTES = 8 * 1024 * 1024
GIT_STEP_TIMEOUT_SECONDS = 120

REFUSAL = {
    "kind": "d1-dependency-inputs",
    "status": "refused",
    "stage": "hosted-readiness",
    "reason": (
        "IMPLEMENTER_BLOCKED: the trusted ledger and frozen fixture are "
        "offline-only; hosted fetch/build, the full Alloto closure, process "
        "cleanup and actual cancellation are unproved"
    ),
    "provenance": {"candidate_code_executed": False},
    "trusted_ledger": {
        "status": "derived-offline-only",
        "delta": "rejected; a separately reviewed exact-SHA ledger is required",
    },
    "hosted_fetch": {"status": "unproved"},
    "alloto_dependency_closure": {"status": "unproved"},
}

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_SCALAR_KEYS = {"name", "version", "source", "checksum"}


class LedgerRejected(RuntimeError):
    """The lock is not the reviewed trusted baseline."""


class FixtureRejected(RuntimeError):
    """The fixture or frozen inputs are not the reviewed bytes/identities."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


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
        raise LedgerRejected(
            "Cargo.lock format is not the reviewed lock format"
        )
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


def _require_real_dir(path: Path) -> Path:
    raw = Path(path)
    if raw.is_symlink():
        raise FixtureRejected(f"reviewed fixture path is a symlink: {raw.name}")
    resolved = Path(os.path.realpath(raw))
    info = resolved.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise FixtureRejected(f"reviewed fixture path is not a directory: {raw.name}")
    return resolved


def _require_regular_file(path: Path) -> Path:
    if path.is_symlink():
        raise FixtureRejected(f"reviewed fixture entry is a symlink: {path.name}")
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise FixtureRejected(f"reviewed fixture entry is not a file: {path.name}")
    return path


def intake_reviewed_fixture(fixtures: Path = FIXTURE_ROOT) -> dict[str, str]:
    """Accept exactly the reviewed baseline fixture files, nothing else."""
    root = _require_real_dir(fixtures)
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        directory = Path(dirpath)
        for name in dirnames:
            candidate = directory / name
            if candidate.is_symlink():
                raise FixtureRejected(
                    f"fixture directory contains a symlink: {name}"
                )
        for name in filenames:
            candidate = _require_regular_file(directory / name)
            relative = str(candidate.relative_to(root))
            found[relative] = candidate
    expected = set(FIXTURE_SOURCE_FILES)
    actual = set(found)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        raise FixtureRejected(
            f"fixture intake is not the reviewed baseline: missing={missing} extra={extra}"
        )
    checked: dict[str, str] = {}
    for relative, pinned in FIXTURE_SOURCE_FILES.items():
        size = found[relative].stat().st_size
        if size > MAX_FIXTURE_BYTES:
            raise FixtureRejected(f"fixture file is unexpectedly large: {relative}")
        digest = sha256_file(found[relative])
        if digest != pinned:
            raise FixtureRejected(f"reviewed fixture source changed: {relative}")
        checked[relative] = digest
    return checked


def render_manifest_text(template: str, git_url: str) -> str:
    if template.count("@GIT_URL@") != 1 or template.count("@GIT_REV@") != 1:
        raise FixtureRejected("fixture manifest template placeholders changed")
    rendered = template.replace("@GIT_URL@", git_url).replace(
        "@GIT_REV@", GIT_FIXTURE_COMMIT
    )
    if "@GIT_" in rendered:
        raise FixtureRejected("fixture manifest contains an unresolved placeholder")
    return rendered


def render_lock_text(template: str, git_url: str) -> str:
    if template.count("@GIT_URL@") != 1:
        raise FixtureRejected("fixture lock template placeholder changed")
    rendered = template.replace("@GIT_URL@", git_url)
    if "@GIT_URL@" in rendered:
        raise FixtureRejected("fixture lock contains an unresolved placeholder")
    return rendered


def verify_fixture_lock(text: str, *, git_url: str) -> dict:
    _, packages = parse_lock_document(text)
    by_name = {entry.get("name"): entry for entry in packages}
    if len(packages) != 3 or set(by_name) != {
        "alloto-preflight-fixture",
        FIXTURE_REGISTRY_NAME,
        FIXTURE_GIT_NAME,
    }:
        raise FixtureRejected(
            "fixture Cargo.lock does not contain exactly the reviewed closure"
        )
    root = by_name["alloto-preflight-fixture"]
    if root.get("version") != "0.1.0" or set(root.get("dependencies", [])) != {
        FIXTURE_REGISTRY_NAME,
        FIXTURE_GIT_NAME,
    }:
        raise FixtureRejected("fixture root package or dependencies changed")
    registry = by_name[FIXTURE_REGISTRY_NAME]
    if (
        registry.get("version") != FIXTURE_REGISTRY_VERSION
        or registry.get("checksum") != FIXTURE_REGISTRY_CHECKSUM
        or registry.get("source") != REGISTRY_ORIGIN
    ):
        raise FixtureRejected("fixture registry package or checksum changed")
    git = by_name[FIXTURE_GIT_NAME]
    expected_prefix = f"git+{git_url}?rev={GIT_FIXTURE_COMMIT}#"
    source = git.get("source")
    if (
        git.get("version") != "0.1.0"
        or not isinstance(source, str)
        or not source.startswith(expected_prefix)
        or source.split("#", 1)[1] != GIT_FIXTURE_COMMIT
        or "checksum" in git
    ):
        raise FixtureRejected("fixture Git dependency revision changed")
    return {
        "packages": sorted(by_name),
        "registry_checksum": registry.get("checksum"),
        "git_commit": GIT_FIXTURE_COMMIT,
        "git_source": source,
    }


def reviewed_fixture_expected(
    fixtures: Path = FIXTURE_ROOT, *, git_url: str
) -> dict[str, str]:
    """Derive the expected prepared bytes from the pinned fixture sources."""
    root = _require_real_dir(fixtures)
    intake_reviewed_fixture(root)
    manifest = render_manifest_text(
        (root / "Cargo.toml.in").read_text(encoding="utf-8"), git_url
    )
    lock = render_lock_text(
        (root / "Cargo.lock.in").read_text(encoding="utf-8"), git_url
    )
    return {
        "Cargo.toml": sha256_bytes(manifest.encode("utf-8")),
        "Cargo.lock": sha256_bytes(lock.encode("utf-8")),
        ".cargo/config.toml": FIXTURE_SOURCE_FILES["config.toml"],
        "src/main.rs": FIXTURE_SOURCE_FILES["src/main.rs"],
    }


def _git_environment() -> dict[str, str]:
    return {
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_DEFAULT_HASH": "sha1",
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_AUTHOR_NAME": "Alloto Preflight",
        "GIT_AUTHOR_EMAIL": "preflight@example.invalid",
        "GIT_COMMITTER_NAME": "Alloto Preflight",
        "GIT_COMMITTER_EMAIL": "preflight@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
        "LC_ALL": "C",
        "TZ": "UTC",
    }


def _run_git(git_bin: Path, argv: list[str], *, cwd: Path) -> str:
    result = subprocess.run(
        [str(git_bin), *argv],
        cwd=str(cwd),
        env=_git_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=GIT_STEP_TIMEOUT_SECONDS,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()[:200]
        raise FixtureRejected(f"fixed Git input step failed: {argv[0]} {detail}")
    return result.stdout.decode("utf-8", "replace").strip()


def initialize_git_fixture(
    *, source: Path, destination: Path, git_bin: Path
) -> dict:
    """Create the fixed local Git input and require its reviewed commit/tree."""
    source = _require_real_dir(source)
    if destination.exists() or destination.is_symlink():
        raise FixtureRejected("fixed Git input destination already exists")
    destination.mkdir(mode=0o700)
    (destination / "src").mkdir(mode=0o700)
    for relative in ("Cargo.toml", "src/lib.rs"):
        shutil.copy2(source / relative, destination / relative)
        os.chmod(destination / relative, 0o644)
    _run_git(git_bin, ["init", "-q", "-b", "main", "--object-format=sha1"], cwd=destination)
    _run_git(git_bin, ["add", "Cargo.toml", "src/lib.rs"], cwd=destination)
    _run_git(git_bin, ["commit", "-q", "-m", "fixture v1"], cwd=destination)
    commit = _run_git(git_bin, ["rev-parse", "HEAD"], cwd=destination)
    tree = _run_git(git_bin, ["rev-parse", "HEAD^{tree}"], cwd=destination)
    status = _run_git(git_bin, ["status", "--porcelain"], cwd=destination)
    if commit != GIT_FIXTURE_COMMIT:
        raise FixtureRejected("fixed Git input commit does not match its pin")
    if tree != GIT_FIXTURE_TREE:
        raise FixtureRejected("fixed Git input tree does not match its pin")
    if status:
        raise FixtureRejected("fixed Git input is not clean")
    cargo_hash = sha256_file(destination / "Cargo.toml")
    lib_hash = sha256_file(destination / "src/lib.rs")
    if (
        cargo_hash != FIXTURE_SOURCE_FILES["git-dep/Cargo.toml"]
        or lib_hash != FIXTURE_SOURCE_FILES["git-dep/src/lib.rs"]
    ):
        raise FixtureRejected("fixed Git input source bytes changed")
    return {
        "commit": commit,
        "tree": tree,
        "clean": True,
        "source_sha256": {"Cargo.toml": cargo_hash, "src/lib.rs": lib_hash},
    }


def verify_git_fixture(git_bin: Path, repository: Path) -> dict:
    commit = _run_git(git_bin, ["rev-parse", "HEAD"], cwd=repository)
    tree = _run_git(git_bin, ["rev-parse", "HEAD^{tree}"], cwd=repository)
    status = _run_git(git_bin, ["status", "--porcelain"], cwd=repository)
    if commit != GIT_FIXTURE_COMMIT or tree != GIT_FIXTURE_TREE:
        raise FixtureRejected("fixed Git input HEAD or tree changed")
    if status:
        raise FixtureRejected("frozen fixed Git input is no longer clean")
    return {"commit": commit, "tree": tree, "clean": True}


def _check_owner(info: os.stat_result, *, trusted_uid: int, build_uid: int | None) -> None:
    if info.st_uid != trusted_uid:
        raise FixtureRejected("frozen input is not owned by the trusted context")
    if build_uid is not None and info.st_uid == build_uid:
        raise FixtureRejected(
            "frozen input shares the build identity and is replaceable"
        )


def freeze_tree(
    root: Path, *, trusted_uid: int | None = None, trusted_gid: int | None = None
) -> None:
    """Remove write permission from a reviewed tree, bottom-up.

    ``trusted_uid``/``trusted_gid`` are supplied only by the privileged later
    caller; synthetic tests freeze as the current user and assert the bits.
    """
    root = _require_real_dir(root)
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        directory = Path(dirpath)
        for name in filenames:
            candidate = _require_regular_file(directory / name)
            os.chmod(candidate, 0o444)
            if trusted_uid is not None:
                os.chown(
                    candidate,
                    trusted_uid,
                    trusted_gid if trusted_gid is not None else -1,
                )
        os.chmod(directory, 0o555)
        if trusted_uid is not None:
            os.chown(
                directory,
                trusted_uid,
                trusted_gid if trusted_gid is not None else -1,
            )


def _freeze_directory(
    path: Path, *, trusted_uid: int | None, trusted_gid: int | None
) -> None:
    os.chmod(path, 0o555)
    if trusted_uid is not None:
        os.chown(
            path, trusted_uid, trusted_gid if trusted_gid is not None else -1
        )


def freeze_ancestors(
    path: Path,
    stop: Path,
    *,
    trusted_uid: int | None = None,
    trusted_gid: int | None = None,
) -> None:
    """Freeze every directory from ``path.parent`` up to and including ``stop``.

    A writable ancestor would let a build identity rename or replace the frozen
    entry even when the leaf itself is read-only.
    """
    path = _require_real_dir(path)
    stop = _require_real_dir(stop)
    if path != stop and stop not in path.parents:
        raise FixtureRejected("ancestor boundary is not above the frozen path")
    if path == stop:
        return
    current = path.parent
    while True:
        _freeze_directory(current, trusted_uid=trusted_uid, trusted_gid=trusted_gid)
        if current == stop:
            break
        if current == current.parent:
            raise FixtureRejected("ancestor boundary was not reached")
        current = current.parent


def _manifest_entry(info: os.stat_result, *, kind: str, digest: str | None) -> dict:
    return {
        "kind": kind,
        "uid": info.st_uid,
        "gid": info.st_gid,
        "mode": stat.S_IMODE(info.st_mode),
        "inode": info.st_ino,
        "sha256": digest,
    }


def assert_frozen(
    root: Path, *, trusted_uid: int, build_uid: int | None = None
) -> dict[str, dict]:
    """Re-check identity and bytes of a frozen tree; return its manifest."""
    root = _require_real_dir(root)
    manifest: dict[str, dict] = {
        ".": _manifest_entry(root.lstat(), kind="dir", digest=None)
    }
    _check_owner(root.lstat(), trusted_uid=trusted_uid, build_uid=build_uid)
    if root.lstat().st_mode & 0o222:
        raise FixtureRejected("frozen tree root is writable")
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        directory = Path(dirpath)
        for name in dirnames:
            candidate = directory / name
            if candidate.is_symlink():
                raise FixtureRejected("frozen tree contains a symlink")
            info = candidate.lstat()
            if not stat.S_ISDIR(info.st_mode):
                raise FixtureRejected("frozen tree contains a non-directory entry")
            if info.st_mode & 0o222:
                raise FixtureRejected("frozen directory is writable")
            _check_owner(info, trusted_uid=trusted_uid, build_uid=build_uid)
            relative = str(candidate.relative_to(root))
            manifest[relative] = _manifest_entry(info, kind="dir", digest=None)
        for name in filenames:
            candidate = _require_regular_file(directory / name)
            info = candidate.lstat()
            if info.st_mode & 0o222:
                raise FixtureRejected("frozen file is writable")
            _check_owner(info, trusted_uid=trusted_uid, build_uid=build_uid)
            relative = str(candidate.relative_to(root))
            manifest[relative] = _manifest_entry(
                info, kind="file", digest=sha256_file(candidate)
            )
    return manifest


def assert_ancestors_frozen(
    path: Path,
    stop: Path,
    *,
    trusted_uid: int,
    build_uid: int | None = None,
) -> dict[str, dict]:
    path = _require_real_dir(path)
    stop = _require_real_dir(stop)
    if path != stop and stop not in path.parents:
        raise FixtureRejected("ancestor boundary is not above the frozen path")
    manifest: dict[str, dict] = {}
    if path == stop:
        return manifest
    current = path.parent
    while True:
        info = current.lstat()
        if info.st_mode & 0o222:
            raise FixtureRejected("frozen input has a writable ancestor")
        _check_owner(info, trusted_uid=trusted_uid, build_uid=build_uid)
        manifest[str(current)] = _manifest_entry(info, kind="dir", digest=None)
        if current == stop:
            break
        if current == current.parent:
            raise FixtureRejected("ancestor boundary was not reached")
        current = current.parent
    return manifest


def _assert_source_bytes(source: Path, expected: dict[str, str]) -> None:
    root = _require_real_dir(source)
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        directory = Path(dirpath)
        for name in dirnames:
            if (directory / name).is_symlink():
                raise FixtureRejected("prepared source contains a symlinked directory")
        for name in filenames:
            candidate = _require_regular_file(directory / name)
            found[str(candidate.relative_to(root))] = candidate
    if set(found) != set(expected):
        raise FixtureRejected(
            "prepared source paths are not exactly the reviewed baseline: "
            f"missing={sorted(set(expected) - set(found))} "
            f"extra={sorted(set(found) - set(expected))}"
        )
    for relative, digest in expected.items():
        if sha256_file(found[relative]) != digest:
            raise FixtureRejected(f"prepared source bytes changed: {relative}")


def _assert_empty_writable_dir(path: Path, *, build_uid: int | None) -> dict:
    if path.is_symlink():
        raise FixtureRejected("writable directory is a symlink")
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode):
        raise FixtureRejected("writable path is not a directory")
    if not info.st_mode & 0o200:
        raise FixtureRejected("writable directory is not owner-writable")
    if build_uid is not None and info.st_uid != build_uid:
        raise FixtureRejected("writable directory is not owned by the build identity")
    if any(path.iterdir()):
        raise FixtureRejected("cache or target is not cold and empty")
    return {"path": str(path), "writable": True, "empty": True}


def _disjoint(one: Path, other: Path) -> None:
    if one == other or one in other.parents or other in one.parents:
        raise FixtureRejected("writable cache/target overlaps frozen inputs")


@dataclass(frozen=True)
class PreparedFixture:
    work: Path
    fixtures: Path
    source: Path
    git_repo: Path
    cache: Path
    target: Path
    git_bin: Path
    git_url: str
    git_commit: str
    git_tree: str
    expected: dict[str, str]
    trusted_uid: int
    build_uid: int | None
    source_manifest: dict[str, dict]
    git_manifest: dict[str, dict]


def prepare_trusted_fixture(
    *,
    work: Path,
    fixtures: Path = FIXTURE_ROOT,
    git_bin: Path | None = None,
    trusted_uid: int | None = None,
    trusted_gid: int | None = None,
    build_uid: int | None = None,
) -> PreparedFixture:
    """Prepare and freeze the reviewed fixture; never fetches or builds."""
    fixtures = _require_real_dir(fixtures)
    intake_reviewed_fixture(fixtures)
    work = Path(os.path.abspath(work))
    if work.exists() or work.is_symlink():
        raise FixtureRejected("the cold work root must not exist")
    work.mkdir(mode=0o700)
    fixture_root = work / "fixture"
    fixture_root.mkdir(mode=0o700)
    source = fixture_root / "source"
    source.mkdir(mode=0o700)
    (source / ".cargo").mkdir(mode=0o700)
    (source / "src").mkdir(mode=0o700)
    git_repo = fixture_root / "git-dep"
    cache = work / "cache"
    cache.mkdir(mode=0o700)
    target = work / "target"
    target.mkdir(mode=0o700)

    resolved_git = Path(
        os.path.realpath(str(git_bin or shutil.which("git") or "/usr/bin/git"))
    )
    if not resolved_git.is_file():
        raise FixtureRejected("a trusted Git executable is required")

    git_url = git_repo.as_uri()
    (source / "Cargo.toml").write_text(
        render_manifest_text(
            (fixtures / "Cargo.toml.in").read_text(encoding="utf-8"), git_url
        ),
        encoding="utf-8",
    )
    shutil.copy2(fixtures / "src/main.rs", source / "src/main.rs")
    shutil.copy2(fixtures / "config.toml", source / ".cargo/config.toml")
    os.chmod(source / "Cargo.toml", 0o644)
    os.chmod(source / "src/main.rs", 0o644)
    os.chmod(source / ".cargo/config.toml", 0o644)

    git_info = initialize_git_fixture(
        source=fixtures / "git-dep", destination=git_repo, git_bin=resolved_git
    )
    rendered_lock = render_lock_text(
        (fixtures / "Cargo.lock.in").read_text(encoding="utf-8"), git_url
    )
    (source / "Cargo.lock").write_text(rendered_lock, encoding="utf-8")
    os.chmod(source / "Cargo.lock", 0o644)
    verify_fixture_lock(rendered_lock, git_url=git_url)

    expected = reviewed_fixture_expected(fixtures, git_url=git_url)
    _assert_source_bytes(source, expected)
    verify_git_fixture(resolved_git, git_repo)

    freeze_tree(source, trusted_uid=trusted_uid, trusted_gid=trusted_gid)
    freeze_tree(git_repo, trusted_uid=trusted_uid, trusted_gid=trusted_gid)
    freeze_ancestors(
        source, work, trusted_uid=trusted_uid, trusted_gid=trusted_gid
    )
    if build_uid is not None:
        for path in (cache, target):
            os.chown(path, build_uid, -1)
            os.chmod(path, 0o700)

    owner_uid = trusted_uid if trusted_uid is not None else os.geteuid()
    source_manifest = assert_frozen(
        source, trusted_uid=owner_uid, build_uid=build_uid
    )
    git_manifest = assert_frozen(
        git_repo, trusted_uid=owner_uid, build_uid=build_uid
    )
    return PreparedFixture(
        work=work,
        fixtures=fixtures,
        source=source,
        git_repo=git_repo,
        cache=cache,
        target=target,
        git_bin=resolved_git,
        git_url=git_url,
        git_commit=git_info["commit"],
        git_tree=git_info["tree"],
        expected=expected,
        trusted_uid=owner_uid,
        build_uid=build_uid,
        source_manifest=source_manifest,
        git_manifest=git_manifest,
    )


def verify_before_offline_build(prepared: PreparedFixture) -> dict:
    """Independently re-check identities and bytes before an offline build."""
    source_manifest = assert_frozen(
        prepared.source,
        trusted_uid=prepared.trusted_uid,
        build_uid=prepared.build_uid,
    )
    if source_manifest != prepared.source_manifest:
        raise FixtureRejected(
            "frozen source identity or bytes changed before the offline build"
        )
    git_manifest = assert_frozen(
        prepared.git_repo,
        trusted_uid=prepared.trusted_uid,
        build_uid=prepared.build_uid,
    )
    if git_manifest != prepared.git_manifest:
        raise FixtureRejected(
            "fixed Git input identity or bytes changed before the offline build"
        )
    ancestors = assert_ancestors_frozen(
        prepared.source,
        prepared.work,
        trusted_uid=prepared.trusted_uid,
        build_uid=prepared.build_uid,
    )
    expected = reviewed_fixture_expected(
        prepared.fixtures, git_url=prepared.git_url
    )
    if expected != prepared.expected:
        raise FixtureRejected("reviewed fixture expectations changed")
    _assert_source_bytes(prepared.source, expected)
    lock_text = (prepared.source / "Cargo.lock").read_text(encoding="utf-8")
    lock = verify_fixture_lock(lock_text, git_url=prepared.git_url)
    if sha256_bytes(lock_text.encode("utf-8")) != expected["Cargo.lock"]:
        raise FixtureRejected("frozen lock bytes changed before the offline build")
    git = verify_git_fixture(prepared.git_bin, prepared.git_repo)
    if (
        assert_frozen(
            prepared.git_repo,
            trusted_uid=prepared.trusted_uid,
            build_uid=prepared.build_uid,
        )
        != prepared.git_manifest
    ):
        raise FixtureRejected(
            "fixed Git input identity or bytes changed while verifying it"
        )
    _assert_empty_writable_dir(prepared.cache, build_uid=prepared.build_uid)
    _assert_empty_writable_dir(prepared.target, build_uid=prepared.build_uid)
    _disjoint(prepared.cache, prepared.target)
    for writable in (prepared.cache, prepared.target):
        _disjoint(writable, prepared.source)
        _disjoint(writable, prepared.git_repo)
    return {
        "source_sha256": expected,
        "source_manifest": source_manifest,
        "git": git,
        "git_manifest": git_manifest,
        "ancestors": ancestors,
        "lock": lock,
        "cache": {"path": str(prepared.cache), "cold": True, "writable": True},
        "target": {"path": str(prepared.target), "cold": True, "writable": True},
        "separate_writable_roots": True,
    }


def main(argv: list[str] | None = None) -> int:
    """Refuse every launch; this module is not a hosted or candidate runner."""
    # No argument parsing, file open, network call, or subprocess is reachable
    # from the CLI.  Even --help and plausible enable flags refuse.
    print(json.dumps(REFUSAL, sort_keys=True))
    return EXIT_REFUSED


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))