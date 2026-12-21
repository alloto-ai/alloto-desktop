#!/usr/bin/env python3
"""Trusted fixed GPUI Git source verification for the reviewed #42 ledger.

This is the Round 4 A2 Git-source continuation after the #58 registry intake.
It is *not* the D1 candidate gate and it does not build Alloto.  It reuses the
pinned #42 ledger after verifying its exact bytes and verifies only the 18
Git-pinned GPUI workspace packages at the single exact commit that ledger
names.  The 638 registry archives already handled by the separate #58 slice,
the three workspace packages, the cold offline build, lifecycle, cancellation
and cleanup remain separate unproved work.

For the exact reviewed public origin and commit the script:

* re-derives the 18 Git package identities (name, version and the fixed
  ``git+https://github.com/zed-industries/gpui?rev=<commit>#<commit>`` source)
  from the reviewed #42 lock and ledger and cross-checks the copied origin and
  pin against the #42 module constants before use;
* creates a private ``0700`` scratch directory under the fixed Darwin temp
  parent, initialises a bare SHA-1 repository from an empty template and runs
  one shallow fetch of the pinned commit only: no tags, no submodules, no
  redirects, no proxy, no credential helper or askpass prompt, HTTP empty and
  proactive authentication disabled, no ambient configuration and only the
  approved protocol.  Hooks are pointed at an empty scratch directory and
  nothing is ever checked out;
* runs every Git command as a bounded child: stdout and stderr are capped
  while they are read, and on overflow or timeout it uses bounded shutdown
  waits for the direct child and explicitly fails if reaping is unconfirmed;
  errors never echo captured output;
  the command-output cap is distinct from the post-fetch accepted-store bounds
  and is not a cap on the fetch transport itself;
* rehashes the raw commit and root tree objects with Git's own SHA-1 object
  format and requires the commit to equal the reviewed pin, requires an empty
  ref namespace and a shallow boundary at that commit, bounds the accepted
  object store, tree listing, tree object and commit object, and reads only
  regular-file ``Cargo.toml`` blobs without following symlinks or submodules;
* parses each candidate manifest as a bounded TOML subset, resolves
  ``[workspace.package]`` version inheritance, and requires every one of the 18
  ledger identities to match exactly one workspace manifest in the pinned
  commit tree;
* optionally seals one internal same-job store result at that verified store
  boundary when the internal capture is requested: the exact origin/revision,
  the canonical private scratch and repository identity, and an immutable,
  bounded path/size/SHA-256 snapshot of only the admissible store entries,
  anchored to checked owned directory descriptors.  Verification inventories
  identities and sizes first, enforces one aggregate budget before and during
  reads, and binds the same store identity and bytes across tree and manifest
  verification.  ``require_verified_git_store`` accepts only the immutable
  verifier-issued proof, re-checks it against the still-live trusted scratch
  and rejects any other origin, revision, path, identity or byte mutation; the
  default #60 path does no extra capture or hashing, and no path or source is
  accepted from a caller and a mutable result or report is never authority;
* removes the private scratch repository afterwards; nothing is retained for a
  build or cache.

The CLI takes no arguments, only prints a bounded JSON report and refuses
unless it runs in the exact official ``workflow_dispatch`` context on the
GitHub-hosted ``macos-15`` runner with ``github-hosted``/``macOS``/``ARM64``
markers.  It never reads a candidate manifest, checks out or compiles Git
project code, executes a shell, invokes Cargo or uses user configuration.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import platform as platform_module
import re
import selectors
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import types
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

EXIT_OK = 0
EXIT_FAILED = 1

REPOSITORY = "alloto-ai/alloto-desktop"
WORKFLOW_FILE = "d1-git-source-intake.yml"
WORKFLOW_NAME = "d1-git-source-intake"
CHECK_NAME = "git-source-intake"
REQUIRED_REF = "refs/heads/main"
REQUIRED_EVENT = "workflow_dispatch"
WORKFLOW_REF = f"{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@{REQUIRED_REF}"
APPROVED_RUNNER = "macos-15"

# Exact reuse pins.  These bytes must be checked before the module is imported
# or executed; changing the #42 ledger needs a separate review.
INVENTORY_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)
REVIEWED_LOCK_SHA256 = (
    "4773def655a0a67b3dd2ef7e14b1f54540ea3d027ea43f1492ee4e4859f3574f"
)
REVIEWED_LEDGER_SHA256 = (
    "4800c3824a1c0eb1afe39827f0d35a63ad14dcc641d44b5b8989f7b3514cd482"
)
REVIEWED_COUNTS = {"packages": 659, "registry": 638, "git": 18, "workspace": 3}

# The single reviewed public origin and commit.  Every value is cross-checked
# against the #42 inventory constants and the derived ledger before use.
GIT_SOURCE_URL = "https://github.com/zed-industries/gpui"
GIT_SOURCE_REV = "531fd5df2f7fb9c6f8406f885c5254dfa5755ba9"
GIT_COMMIT_SOURCE = (
    f"git+{GIT_SOURCE_URL}?rev={GIT_SOURCE_REV}#{GIT_SOURCE_REV}"
)
APPROVED_GIT_SOURCE_URLS = frozenset((GIT_SOURCE_URL,))
APPROVED_GIT_SOURCE_REVS = frozenset((GIT_SOURCE_REV,))

# The reviewed Git binary and fixed scratch parent.  Ambient PATH, HOME, TMPDIR,
# XDG, GIT_*, HTTP(S)_PROXY, SSL_* and credential variables are never inherited:
# git_environment() builds the complete child environment from scratch.
GIT_BIN = Path("/usr/bin/git")
TRUSTED_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"
TEMP_PARENT = Path("/private/var/tmp")
SCRATCH_PREFIX = "alloto-git-source-intake-"
REPOSITORY_NAME = "repo.git"

# Command timeouts, accepted-store and object bounds.  FETCH_TIMEOUT is a
# per-command wall-clock deadline before bounded shutdown; the workflow's job
# timeout bounds the whole run.  The byte/object bounds are enforced on the
# fetched store before any manifest is read; Python does not impose a streaming
# byte cap on Git's HTTP transport itself.  Git child stdout/stderr are capped
# while they are read by run_git(), which is a separate command-output bound.
FETCH_TIMEOUT = 300
GIT_TIMEOUT = 60
CHILD_REAP_TIMEOUT = 5
READ_CHUNK_BYTES = 64 * 1024
MAX_FETCHED_BYTES = 256 * 1024 * 1024
MAX_FETCHED_OBJECTS = 50000
MAX_REPOSITORY_FILES = 4096
MAX_COMMIT_BYTES = 64 * 1024
MAX_TREE_OBJECT_BYTES = 8 * 1024 * 1024
MAX_TREE_LIST_BYTES = 4 * 1024 * 1024
MAX_TREE_ENTRIES = 20000
MAX_MANIFEST_BYTES = 256 * 1024
MAX_MANIFEST_COUNT = 512
MAX_GIT_OUTPUT = 16 * 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024
MAX_FAILURE_MESSAGE = 1024

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SEMVER_ID = r"[0-9A-Za-z-]+"
_VERSION = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+"
    r"(?:-" + _SEMVER_ID + r"(?:\." + _SEMVER_ID + r")*)?"
    r"(?:\+" + _SEMVER_ID + r"(?:\." + _SEMVER_ID + r")*)?$"
)
_MANIFEST_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
_PACK_FILE = re.compile(r"^objects/pack/pack-[0-9a-f]{40}\.(pack|idx|rev)$")
_LOOSE_OBJECT = re.compile(r"^objects/[0-9a-f]{2}/[0-9a-f]{38}$")
_LOOSE_DIRECTORY = re.compile(r"^objects/[0-9a-f]{2}$")

# Fixed repository layout allowed after the single shallow fetch.  Anything
# else (hooks, remotes, FETCH_HEAD, packed refs, working tree files, assets)
# fails closed.
_ALLOWED_REPOSITORY_FILES = frozenset(("HEAD", "config", "shallow"))
_ALLOWED_REPOSITORY_DIRECTORIES = frozenset(
    (
        "branches",
        "objects",
        "objects/info",
        "objects/pack",
        "refs",
        "refs/heads",
        "refs/tags",
    )
)
_ALLOWED_LOCAL_CONFIG_KEYS = frozenset(
    (
        "core.repositoryformatversion",
        "core.filemode",
        "core.bare",
        "core.logallrefupdates",
        "core.ignorecase",
        "core.precomposeunicode",
        "core.symlinks",
    )
)
# Fixed per-invocation Git configuration for every scratch invocation.
_INLINE_WORKSPACE = re.compile(r"^\{\s*workspace\s*=\s*true\s*\}$")


class PreflightError(RuntimeError):
    """A required prerequisite or proof failed."""


class ManifestRejected(PreflightError):
    """A candidate manifest is not the reviewed bounded subset."""


# One private sentinel for the immutable store proof.  The value is never
# serialised into the JSON report and is only reachable through this module, so
# a caller-built mapping, dataclass, copy or pickled record cannot reuse the
# seal.  The proof is the only accepted authority; the mutable #60 result and
# JSON report are never consulted for store identity.
_PROOF_SEAL = object()


@dataclasses.dataclass(frozen=True)
class _StoreEntry:
    """One admissible regular store file and its verified bytes digest."""

    path: str
    size: int
    sha256: str


@dataclasses.dataclass(frozen=True)
class _StoreInventoryEntry:
    """Pre-hash identity and size recorded for one admissible store file."""

    path: str
    size: int
    dev: int
    ino: int


@dataclasses.dataclass(frozen=True)
class _VerifiedStoreSnapshot:
    """Immutable same-job snapshot of the exact verified scratch store."""

    origin: str
    revision: str
    scratch_path: str
    scratch_identity: tuple
    repository_identity: tuple
    entries: tuple
    store_bytes: int
    store_sha256: str


@dataclasses.dataclass(frozen=True)
class _VerifiedGitStoreProof:
    """Immutable verifier-issued proof of one verified store and its tree.

    This is the exact object returned by ``verify_fixed_git_source`` when the
    internal capture is requested and it is the only object
    ``require_verified_git_store`` accepts.  It is frozen, carries an
    ``init=False`` private seal that ``dataclasses.replace`` cannot restore,
    and refuses copying, pickling and reconstruction, so a mutable result
    mapping, copied record or plain token is never authority.
    """

    tree: str
    snapshot: _VerifiedStoreSnapshot
    _seal: object = dataclasses.field(
        init=False, repr=False, compare=False, default=None
    )

    def __copy__(self):
        raise PreflightError("the Git store proof cannot be copied")

    def __deepcopy__(self, memo):
        raise PreflightError("the Git store proof cannot be copied")

    def __reduce_ex__(self, protocol):
        raise PreflightError("the Git store proof cannot be serialized")


def _seal_git_store(
    snapshot: _VerifiedStoreSnapshot, *, tree: str
) -> _VerifiedGitStoreProof:
    require(
        type(snapshot) is _VerifiedStoreSnapshot,
        "Git store snapshot is not a verified snapshot",
    )
    require(
        isinstance(tree, str) and _HEX40.fullmatch(tree) is not None,
        "sealed store tree is not a full object ID",
    )
    proof = _VerifiedGitStoreProof(tree=tree, snapshot=snapshot)
    object.__setattr__(proof, "_seal", _PROOF_SEAL)
    return proof


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PreflightError(message)


def require_manifest(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestRejected(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_object_id(kind: str, content: bytes) -> str:
    """Recompute a Git SHA-1 object ID from raw object bytes."""
    header = f"{kind} {len(content)}\0".encode("ascii")
    return hashlib.sha1(header + content).hexdigest()


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def load_verified_module(name: str, path: Path, expected_sha256: str):
    """Load only bytes whose SHA-256 is checked before compilation/execution."""
    data = path.read_bytes()
    actual = sha256_bytes(data)
    require(
        actual == expected_sha256,
        f"pinned module bytes changed before load: {path.name}",
    )
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    code = compile(data, str(path), "exec")
    exec(code, module.__dict__)
    return module


inventory = load_verified_module(
    "d1_dependency_inputs",
    HERE / "d1_dependency_inputs.py",
    INVENTORY_MODULE_SHA256,
)


def verify_baseline_pins() -> dict:
    """Check the #42 constants before trusting any derived ledger value."""
    require(
        inventory.REVIEWED_LOCK_SHA256 == REVIEWED_LOCK_SHA256,
        "#42 reviewed lock pin changed",
    )
    require(
        inventory.REVIEWED_LEDGER_SHA256 == REVIEWED_LEDGER_SHA256,
        "#42 reviewed ledger pin changed",
    )
    require(
        inventory.REVIEWED_COUNTS == REVIEWED_COUNTS,
        "#42 reviewed package counts changed",
    )
    require(
        inventory.GIT_ORIGIN_URL == GIT_SOURCE_URL,
        "#42 reviewed Git origin URL changed",
    )
    require(
        inventory.GIT_ORIGIN_REV == GIT_SOURCE_REV,
        "#42 reviewed Git origin revision changed",
    )
    return {
        "inventory_module_sha256": INVENTORY_MODULE_SHA256,
        "lock_sha256": REVIEWED_LOCK_SHA256,
        "ledger_sha256": REVIEWED_LEDGER_SHA256,
        "counts": dict(REVIEWED_COUNTS),
        "git_origin": {"url": GIT_SOURCE_URL, "rev": GIT_SOURCE_REV},
    }


def validate_baseline_ledger(ledger: dict) -> dict:
    """Require the exact reviewed 5c2d40d ledger body and package classes."""
    require(isinstance(ledger, dict), "reviewed ledger is not an object")
    require(
        ledger.get("lock_sha256") == REVIEWED_LOCK_SHA256,
        "reviewed ledger names a different Cargo.lock",
    )
    require(
        ledger.get("ledger_sha256") == REVIEWED_LEDGER_SHA256,
        "reviewed ledger digest changed",
    )
    require(
        inventory.ledger_digest(ledger) == REVIEWED_LEDGER_SHA256,
        "reviewed ledger body does not match its digest",
    )
    require(
        ledger.get("counts") == REVIEWED_COUNTS,
        "reviewed ledger counts changed",
    )
    packages = ledger.get("packages")
    require(
        isinstance(packages, list) and len(packages) == REVIEWED_COUNTS["packages"],
        "reviewed ledger package count changed",
    )
    actual = {"packages": len(packages), "registry": 0, "git": 0, "workspace": 0}
    for entry in packages:
        require(isinstance(entry, dict), "reviewed ledger package is not an object")
        kind = entry.get("kind")
        require(
            kind in ("registry", "git", "workspace"),
            "reviewed ledger has an unknown package class",
        )
        actual[kind] += 1
    require(actual == REVIEWED_COUNTS, "reviewed ledger package classes changed")
    origins = ledger.get("origins")
    require(isinstance(origins, dict), "reviewed ledger origins are missing")
    require(
        origins.get("registry") == [inventory.REGISTRY_ORIGIN],
        "reviewed ledger registry origin changed",
    )
    require(
        origins.get("git")
        == [{"url": GIT_SOURCE_URL, "rev": GIT_SOURCE_REV}],
        "reviewed ledger Git origin changed",
    )
    require(
        origins.get("workspace")
        == [
            {"name": name, "version": version}
            for name, version in sorted(inventory.WORKSPACE_PACKAGES)
        ],
        "reviewed ledger workspace origin changed",
    )
    return ledger


def verify_reviewed_baseline() -> dict:
    return validate_baseline_ledger(inventory.derive_reviewed_ledger())


def require_approved_git_source_url(url: str) -> str:
    """Accept only the exact reviewed lower-case HTTPS GPUI Git origin."""
    require(
        isinstance(url, str) and url == url.lower(),
        "Git source URL is not lower-case",
    )
    require(url == GIT_SOURCE_URL, "Git source URL is not the reviewed origin")
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https", "Git source URL is not HTTPS")
    require(parsed.netloc == "github.com", "Git source URL origin is not approved")
    require(
        parsed.username is None and parsed.password is None,
        "Git source URL has userinfo",
    )
    require(parsed.port is None, "Git source URL has a non-default port")
    require(
        parsed.path == "/zed-industries/gpui",
        "Git source URL path is not approved",
    )
    require(
        parsed.query == "" and parsed.fragment == "",
        "Git source URL has query/fragment",
    )
    require("%" not in url and "\\" not in url, "Git source URL is not canonical")
    return url


def require_approved_git_pin(rev: str) -> str:
    """Accept only the exact reviewed full-length lowercase commit pin."""
    require(
        isinstance(rev, str) and _HEX40.fullmatch(rev) is not None,
        "Git source pin is not a full 40-character lowercase commit SHA",
    )
    require(rev == GIT_SOURCE_REV, "Git source pin is not the reviewed revision")
    return rev


def git_package_identity(entry: dict) -> dict:
    """Derive one fixed Git package identity exclusively from a ledger entry."""
    require(isinstance(entry, dict), "Git ledger entry is not an object")
    require(entry.get("kind") == "git", "package is not a Git package")
    require(
        entry.get("checksum") is None,
        "Git package unexpectedly carries a checksum",
    )
    require(
        entry.get("commit") == GIT_SOURCE_REV,
        "Git package commit is not the reviewed revision",
    )
    require(
        entry.get("source") == GIT_COMMIT_SOURCE,
        "Git package source is not the reviewed origin and revision",
    )
    name = entry.get("name")
    version = entry.get("version")
    require(
        isinstance(name, str) and _NAME.fullmatch(name) is not None,
        "Git package name is not allowed",
    )
    require(
        isinstance(version, str) and _VERSION.fullmatch(version) is not None,
        "Git package version is not allowed",
    )
    return {"name": name, "version": version, "commit": GIT_SOURCE_REV}


def plan_git_packages(ledger: dict) -> list[dict]:
    """Return the exact 18 Git package identities named by the reviewed ledger."""
    require(isinstance(ledger, dict), "ledger is not an object")
    origins = ledger.get("origins")
    require(isinstance(origins, dict), "ledger origins are missing")
    require(
        origins.get("git")
        == [{"url": GIT_SOURCE_URL, "rev": GIT_SOURCE_REV}],
        "ledger Git origin is not the reviewed origin and revision",
    )
    packages = ledger.get("packages")
    require(isinstance(packages, list), "ledger packages are missing")
    planned: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in packages:
        if not isinstance(entry, dict) or entry.get("kind") != "git":
            continue
        identity = git_package_identity(entry)
        key = (identity["name"], identity["version"])
        require(key not in seen, "Git package identity is repeated")
        seen.add(key)
        planned.append(identity)
    require(
        len(planned) == REVIEWED_COUNTS["git"],
        "Git package count is not the reviewed 18",
    )
    planned.sort(key=lambda package: (package["name"], package["version"]))
    return planned


def git_packages_digest(packages: list[dict]) -> str:
    body = json.dumps(packages, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(body.encode("utf-8"))


def verify_private_dir(path: Path) -> dict:
    info = os.lstat(path)
    require(stat.S_ISDIR(info.st_mode), f"not a directory: {path.name}")
    require(not stat.S_ISLNK(info.st_mode), f"linked directory: {path.name}")
    require(info.st_uid == os.geteuid(), f"unexpected owner: {path.name}")
    require(info.st_mode & 0o077 == 0, f"directory is not private: {path.name}")
    return {
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
        "dev": info.st_dev,
        "ino": info.st_ino,
    }


def _stat_identity(info) -> tuple:
    """Return the canonical (mode, uid, gid, dev, ino) identity of a stat."""
    return (
        stat.S_IMODE(info.st_mode),
        info.st_uid,
        info.st_gid,
        info.st_dev,
        info.st_ino,
    )


def _open_checked_dir(path: Path, *, private: bool) -> tuple[int, tuple]:
    """Open an owned directory by descriptor, never following a link.

    The returned descriptor is the anchor for every nested read; callers must
    keep it open for the lifetime of the check and close it in ``finally``.
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    descriptor = os.open(str(path), flags)
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISDIR(info.st_mode), f"not a directory: {path.name}")
        require(info.st_uid == os.geteuid(), f"unexpected owner: {path.name}")
        if private:
            require(
                info.st_mode & 0o077 == 0,
                f"directory is not private: {path.name}",
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor, _stat_identity(info)


def _open_child_dir(
    parent_fd: int, name: str, *, expected: tuple | None
) -> int:
    """Open one nested directory relative to a checked parent descriptor."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
    )
    try:
        descriptor = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise PreflightError("store directory could not be opened") from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISDIR(info.st_mode), "store entry is not a directory")
        require(info.st_uid == os.geteuid(), "store directory has a foreign owner")
        if expected is not None:
            require(
                (info.st_dev, info.st_ino) == expected,
                "store directory changed identity",
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _hash_store_entry(
    parent_fd: int,
    name: str,
    record: _StoreInventoryEntry,
    *,
    remaining: int,
) -> str:
    """Hash one file relative to its checked parent, bounded by one budget.

    The identity and size recorded before hashing must match exactly, the file
    is opened ``nofollow``, and at most ``record.size`` (<= ``remaining``)
    bytes are ever read.
    """
    require(
        isinstance(record, _StoreInventoryEntry),
        "store entry identity is missing",
    )
    require(
        0 <= record.size <= remaining,
        "store entry exceeded its aggregate byte budget",
    )
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        raise PreflightError("store entry could not be opened") from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), "store entry is not a regular file")
        require(info.st_nlink == 1, "store entry is a hard link")
        require(info.st_uid == os.geteuid(), "store entry has a foreign owner")
        require(
            (info.st_dev, info.st_ino) == (record.dev, record.ino),
            "store entry changed identity",
        )
        require(info.st_size == record.size, "store entry changed size")
        digest = hashlib.sha256()
        total = 0
        while total < record.size:
            try:
                chunk = os.read(
                    descriptor, min(READ_CHUNK_BYTES, record.size - total)
                )
            except InterruptedError:
                continue
            if not chunk:
                raise PreflightError("store entry changed while reading")
            total += len(chunk)
            require(
                total <= record.size and total <= remaining,
                "store entry exceeded its aggregate byte budget",
            )
            digest.update(chunk)
        after = os.fstat(descriptor)
        require(
            (after.st_dev, after.st_ino) == (record.dev, record.ino)
            and after.st_size == record.size
            and after.st_nlink == 1,
            "store entry changed while reading",
        )
    finally:
        os.close(descriptor)
    return digest.hexdigest()


def create_scratch_layout(scratch: Path) -> dict:
    """Create the private empty template/hooks/home/tmp scratch directories."""
    layout = {}
    for name in ("home", "tmp", "template", "hooks"):
        path = scratch / name
        path.mkdir(mode=0o700)
        layout[name] = verify_private_dir(path)
    return layout


def git_environment(scratch: Path, *, allowed_protocol: str) -> dict[str, str]:
    """Build a fixed Git environment; no ambient variable is inherited."""
    require(
        allowed_protocol in ("https", "file"),
        "unexpected Git protocol allowance",
    )
    return {
        "PATH": TRUSTED_PATH,
        "HOME": str(scratch / "home"),
        "TMPDIR": str(scratch / "tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_COUNT": "0",
        "GIT_CEILING_DIRECTORIES": str(scratch),
        "GIT_OPTIONAL_LOCKS": "0",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_ASKPASS": "/usr/bin/false",
        "SSH_ASKPASS": "/usr/bin/false",
        "GIT_DEFAULT_HASH": "sha1",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_ALLOW_PROTOCOL": allowed_protocol,
    }


def _stop_child(process: subprocess.Popen) -> None:
    """Attempt bounded shutdown and confirm reaping of the direct child only."""
    try:
        process.terminate()
    except OSError:
        pass
    try:
        process.wait(timeout=CHILD_REAP_TIMEOUT)
    except (subprocess.TimeoutExpired, OSError):
        try:
            process.kill()
        except OSError:
            pass
        try:
            process.wait(timeout=CHILD_REAP_TIMEOUT)
        except (subprocess.TimeoutExpired, OSError):
            raise PreflightError(
                "could not confirm direct Git child reaping after kill attempt"
            ) from None


def run_git(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    label: str,
    timeout: int = GIT_TIMEOUT,
    max_output: int = MAX_GIT_OUTPUT,
) -> subprocess.CompletedProcess:
    """Run the fixed Git binary with output caps enforced while reading.

    stdout and stderr are read through a selector and each stream is bounded
    to ``max_output`` bytes while it is being read. On overflow or timeout,
    attempt bounded direct-child shutdown and fail without echoing output,
    explicitly reporting if reaping cannot be confirmed.
    """
    require(
        GIT_BIN.is_file() and os.access(str(GIT_BIN), os.X_OK),
        "the reviewed Git binary is missing",
    )
    command = [str(GIT_BIN), *argv]
    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            close_fds=True,
        )
    except OSError as exc:
        raise PreflightError(f"{label} could not start: {type(exc).__name__}") from exc
    selector = None
    try:
        selector = selectors.DefaultSelector()
        buffers = {"stdout": bytearray(), "stderr": bytearray()}
        deadline = time.monotonic() + timeout
        selector.register(process.stdout, selectors.EVENT_READ, "stdout")
        selector.register(process.stderr, selectors.EVENT_READ, "stderr")
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PreflightError(f"{label} timed out")
            for key, _ in selector.select(timeout=remaining):
                name = key.data
                try:
                    chunk = os.read(key.fileobj.fileno(), READ_CHUNK_BYTES)
                except InterruptedError:
                    continue
                except OSError as exc:
                    raise PreflightError(
                        f"{label} output could not be read"
                    ) from exc
                if not chunk:
                    selector.unregister(key.fileobj)
                    key.fileobj.close()
                    continue
                buffer = buffers[name]
                if len(buffer) + len(chunk) > max_output:
                    raise PreflightError(f"{label} output exceeded its bound")
                buffer.extend(chunk)
        remaining = deadline - time.monotonic()
        try:
            returncode = process.wait(timeout=max(remaining, 0.0))
        except subprocess.TimeoutExpired as exc:
            raise PreflightError(f"{label} timed out") from exc
    except BaseException:
        _stop_child(process)
        raise
    finally:
        if selector is not None:
            selector.close()
        for stream in (process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    if returncode != 0:
        raise PreflightError(f"{label} failed (exit {returncode})")
    return subprocess.CompletedProcess(
        command,
        returncode,
        bytes(buffers["stdout"]),
        bytes(buffers["stderr"]),
    )


def git_isolation_config(scratch: Path) -> list[str]:
    """Fixed per-invocation configuration shared by every scratch command."""
    return [
        "-c",
        f"core.hooksPath={scratch / 'hooks'}",
        "-c",
        "gc.auto=0",
        "-c",
        "maintenance.auto=false",
        "-c",
        "submodule.recurse=false",
        "-c",
        "http.followRedirects=false",
        "-c",
        "http.proxy=",
        "-c",
        "http.sslVerify=true",
        "-c",
        "http.emptyAuth=false",
        "-c",
        "http.proactiveAuth=none",
        "-c",
        "credential.helper=",
        "-c",
        "transfer.fsckObjects=true",
    ]


def init_scratch_repository(scratch: Path, *, env: dict[str, str]) -> Path:
    """Initialise a bare SHA-1 scratch repository from the empty template."""
    repo = scratch / REPOSITORY_NAME
    require(not repo.exists(), "scratch repository already exists")
    template = scratch / "template"
    require(
        template.is_dir() and not any(template.iterdir()),
        "the empty Git template is not empty",
    )
    run_git(
        [
            *git_isolation_config(scratch),
            "-c",
            "init.defaultBranch=main",
            "init",
            "--bare",
            "--quiet",
            "--object-format=sha1",
            "-b",
            "main",
            f"--template={template}",
            str(repo),
        ],
        cwd=scratch,
        env=env,
        label="git init",
    )
    require(repo.is_dir(), "git init did not create the bare scratch repository")
    return repo


def read_local_config(repo: Path, *, scratch: Path, env: dict[str, str]) -> dict:
    output = run_git(
        [
            *git_isolation_config(scratch),
            "config",
            "--local",
            "--list",
        ],
        cwd=repo,
        env=env,
        label="git config --local --list",
        max_output=4096,
    ).stdout
    try:
        text = output.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PreflightError("scratch repository config is not UTF-8") from exc
    entries = {}
    for raw in text.splitlines():
        key, separator, value = raw.partition("=")
        require(
            separator == "=" and key != "",
            "scratch repository config is malformed",
        )
        require(key not in entries, "scratch repository config repeats a key")
        entries[key] = value
    return entries


def verify_scratch_config(repo: Path, *, scratch: Path, env: dict[str, str]) -> dict:
    """Reject any scratch config key that could redirect or execute anything."""
    entries = read_local_config(repo, scratch=scratch, env=env)
    unexpected = sorted(set(entries) - _ALLOWED_LOCAL_CONFIG_KEYS)
    require(
        not unexpected,
        "scratch repository has an unexpected config key: "
        + ", ".join(unexpected[:5]),
    )
    require(
        entries.get("core.repositoryformatversion") == "0",
        "scratch repository format version changed",
    )
    require(
        entries.get("core.bare") == "true",
        "scratch repository is not bare",
    )
    return entries


def fetch_pinned_commit(
    repo: Path,
    *,
    url: str,
    rev: str,
    approved_urls: frozenset,
    approved_revs: frozenset,
    scratch: Path,
    env: dict[str, str],
) -> dict:
    """Fetch exactly one pinned commit from an approved fixed origin.

    ``run_intake`` is the only production caller and passes the reviewed
    origin and revision allowlists, full pin and restricted protocol; the
    fetch re-checks the allowlists and pin shape before running Git.
    """
    require(
        isinstance(approved_urls, frozenset) and len(approved_urls) > 0,
        "approved Git origins are missing",
    )
    require(
        isinstance(approved_revs, frozenset) and len(approved_revs) > 0,
        "approved Git revisions are missing",
    )
    require(url in approved_urls, "Git source URL is not approved")
    require(
        isinstance(rev, str) and _HEX40.fullmatch(rev) is not None,
        "Git fetch pin is not a full 40-character lowercase commit SHA",
    )
    require(rev in approved_revs, "Git fetch pin is not an approved revision")
    run_git(
        [
            *git_isolation_config(scratch),
            "fetch",
            "--no-tags",
            "--depth=1",
            "--no-recurse-submodules",
            "--no-write-fetch-head",
            "--quiet",
            url,
            rev,
        ],
        cwd=repo,
        env=env,
        label="git fetch",
        timeout=FETCH_TIMEOUT,
    )
    return {"url": url, "commit": rev, "depth": 1}


def _allowed_store_directory(relative: str) -> bool:
    return (
        relative in _ALLOWED_REPOSITORY_DIRECTORIES
        or _LOOSE_DIRECTORY.fullmatch(relative) is not None
    )


def _allowed_store_file(relative: str) -> bool:
    return (
        relative in _ALLOWED_REPOSITORY_FILES
        or _PACK_FILE.fullmatch(relative) is not None
        or _LOOSE_OBJECT.fullmatch(relative) is not None
    )


def _scan_store(repo_fd: int) -> tuple[dict, dict]:
    """Walk a checked repository descriptor and record file identities/sizes.

    Every nested directory is reopened relative to its checked parent with
    ``O_NOFOLLOW`` and must keep the identity recorded before it is entered.
    Symbolic links, special files and unknown names fail closed.  The returned
    inventory is the pre-hash identity/size authority for one store snapshot.
    """
    root = os.fstat(repo_fd)
    files: dict[str, _StoreInventoryEntry] = {}
    directories: dict[str, tuple] = {"": (root.st_dev, root.st_ino)}

    def visit(relative: str, descriptor: int) -> None:
        for name in sorted(os.listdir(descriptor)):
            rel = f"{relative}/{name}" if relative else name
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            require(
                not stat.S_ISLNK(info.st_mode),
                "scratch repository contains a symbolic link",
            )
            if stat.S_ISDIR(info.st_mode):
                require(
                    _allowed_store_directory(rel),
                    f"scratch repository has an unexpected directory: {rel}",
                )
                expected = (info.st_dev, info.st_ino)
                child = _open_child_dir(descriptor, name, expected=expected)
                try:
                    directories[rel] = expected
                    visit(rel, child)
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode):
                require(
                    _allowed_store_file(rel),
                    f"scratch repository has an unexpected file: {rel}",
                )
                require(
                    len(files) < MAX_REPOSITORY_FILES,
                    "scratch repository has too many files",
                )
                files[rel] = _StoreInventoryEntry(
                    path=rel,
                    size=info.st_size,
                    dev=info.st_dev,
                    ino=info.st_ino,
                )
            else:
                raise PreflightError(
                    "scratch repository contains a special file"
                )

    visit("", repo_fd)
    return files, directories


def inventory_repository(repo: Path) -> dict:
    """List every scratch repository file by checked descriptor, rejecting links."""
    descriptor, _identity = _open_checked_dir(repo, private=False)
    try:
        files, _directories = _scan_store(descriptor)
    finally:
        os.close(descriptor)
    return {path: record.size for path, record in files.items()}


def verify_repository_state(
    repo: Path, *, scratch: Path, rev: str, env: dict[str, str]
) -> dict:
    """Prove the fetched scratch repository is fixed, empty of refs and bound."""
    hooks = scratch / "hooks"
    require(
        hooks.is_dir() and not any(hooks.iterdir()),
        "isolated hooks directory is not empty",
    )
    head = (repo / "HEAD").read_bytes() if (repo / "HEAD").is_file() else b""
    require(
        head == b"ref: refs/heads/main\n",
        "scratch repository HEAD is not the fixed branch",
    )
    require(
        not (repo / "FETCH_HEAD").exists(),
        "fetch unexpectedly wrote FETCH_HEAD",
    )
    require(
        not (repo / "packed-refs").exists(),
        "the shallow fetch unexpectedly wrote packed refs",
    )
    shallow = repo / "shallow"
    require(shallow.is_file(), "the shallow fetch did not record its boundary")
    require(
        shallow.read_bytes() == (rev + "\n").encode("ascii"),
        "shallow boundary is not the pinned commit",
    )
    refs = run_git(
        [
            *git_isolation_config(scratch),
            "for-each-ref",
            "--format=%(refname)",
        ],
        cwd=repo,
        env=env,
        label="git for-each-ref",
        max_output=4096,
    ).stdout
    require(refs == b"", "the shallow fetch unexpectedly created refs")
    config = verify_scratch_config(repo, scratch=scratch, env=env)
    files = inventory_repository(repo)
    pack_files = sorted(
        name
        for name in files
        if name.startswith("objects/pack/") and name.endswith(".pack")
    )
    require(len(pack_files) > 0, "the shallow fetch wrote no pack")
    pack_bytes = sum(
        size for name, size in files.items() if name.startswith("objects/pack/")
    )
    fetched_bytes = sum(files.values())
    require(
        pack_bytes <= MAX_FETCHED_BYTES,
        "fetched pack exceeded its byte bound",
    )
    require(
        fetched_bytes <= MAX_FETCHED_BYTES,
        "fetched object store exceeded its byte bound",
    )
    counts_output = run_git(
        [
            *git_isolation_config(scratch),
            "count-objects",
            "-v",
        ],
        cwd=repo,
        env=env,
        label="git count-objects",
        max_output=4096,
    ).stdout
    try:
        counts_text = counts_output.decode("ascii")
    except UnicodeDecodeError as exc:
        raise PreflightError("git count-objects output is not ASCII") from exc
    fields = {}
    for line in counts_text.splitlines():
        key, separator, value = line.partition(": ")
        require(
            separator == ": " and value.isdigit(),
            "git count-objects output is malformed",
        )
        fields[key] = int(value)
    for key in ("count", "in-pack", "packs"):
        require(key in fields, "git count-objects output is missing its counts")
    fetched_objects = fields["count"] + fields["in-pack"]
    require(
        0 < fetched_objects <= MAX_FETCHED_OBJECTS,
        "fetched object count exceeded its bound",
    )
    require(
        fields["packs"] == len(pack_files),
        "git count-objects disagrees with the fetched pack files",
    )
    return {
        "fetched_bytes": fetched_bytes,
        "pack_bytes": pack_bytes,
        "fetched_objects": fetched_objects,
        "packs": len(pack_files),
        "shallow": rev,
        "refs": 0,
        "fetch_head": False,
        "packed_refs": False,
        "hooks_empty": True,
        "config_keys": sorted(config),
    }


def _hash_store(
    repo_fd: int,
    files: dict,
    directories: dict,
    *,
    cap: int,
) -> tuple[list, int]:
    """Hash a scanned store under one aggregate byte budget.

    Every directory and file identity recorded by ``_scan_store`` is re-checked
    against the descriptor that is read, and the running total can never exceed
    ``cap``.  No byte is read before the aggregate inventory is accepted.
    """
    entries: list[_StoreEntry] = []
    total = 0
    seen: set[str] = set()

    def visit(relative: str, descriptor: int) -> None:
        nonlocal total
        info = os.fstat(descriptor)
        require(
            (info.st_dev, info.st_ino) == directories[relative],
            "store directory changed identity",
        )
        for name in sorted(os.listdir(descriptor)):
            rel = f"{relative}/{name}" if relative else name
            info = os.stat(name, dir_fd=descriptor, follow_symlinks=False)
            require(
                not stat.S_ISLNK(info.st_mode),
                "scratch repository contains a symbolic link",
            )
            if stat.S_ISDIR(info.st_mode):
                require(
                    rel in directories,
                    f"scratch repository has an unexpected directory: {rel}",
                )
                require(
                    (info.st_dev, info.st_ino) == directories[rel],
                    "store directory changed identity",
                )
                child = _open_child_dir(
                    descriptor, name, expected=directories[rel]
                )
                try:
                    visit(rel, child)
                finally:
                    os.close(child)
            elif stat.S_ISREG(info.st_mode):
                require(
                    rel in files,
                    f"scratch repository has an unexpected file: {rel}",
                )
                record = files[rel]
                require(
                    (info.st_dev, info.st_ino) == (record.dev, record.ino),
                    "store entry changed identity",
                )
                require(
                    info.st_size == record.size,
                    "store entry changed size",
                )
                remaining = cap - total
                require(
                    record.size <= remaining,
                    "verified store exceeded its byte bound",
                )
                digest = _hash_store_entry(
                    descriptor, name, record, remaining=remaining
                )
                total += record.size
                seen.add(rel)
                entries.append(
                    _StoreEntry(path=rel, size=record.size, sha256=digest)
                )
            else:
                raise PreflightError(
                    "scratch repository contains a special file"
                )

    visit("", repo_fd)
    require(
        seen == set(files),
        "the verified store inventory changed during hashing",
    )
    return sorted(entries, key=lambda entry: entry.path), total


def _capture_verified_store(
    scratch: Path, repo: Path, *, origin: str, revision: str
) -> _VerifiedStoreSnapshot:
    """Snapshot the admissible store entries at one verified boundary.

    The scratch and repository are opened by checked, owned, nofollow directory
    descriptors and every nested directory is reopened relative to its parent.
    The identity and size of every file are recorded before hashing, the
    aggregate inventory is bounded before any byte is read, and one running
    budget bounds every read so the configured cap is never exceeded.  The
    returned dataclass is frozen and holds only path/size/SHA-256 records.
    """
    require(
        isinstance(origin, str) and origin != "",
        "sealed store origin is missing",
    )
    require(
        isinstance(revision, str) and _HEX40.fullmatch(revision) is not None,
        "sealed store revision is not a full 40-character lowercase commit SHA",
    )
    require(isinstance(scratch, Path), "the verified scratch path is missing")
    require(
        repo == scratch / REPOSITORY_NAME,
        "the store repository path is not the fixed scratch repository",
    )
    scratch_path = str(scratch.absolute())
    scratch_fd, scratch_identity = _open_checked_dir(scratch, private=True)
    try:
        repo_fd = _open_child_dir(scratch_fd, REPOSITORY_NAME, expected=None)
        try:
            repository_identity = _stat_identity(os.fstat(repo_fd))
            files, directories = _scan_store(repo_fd)
            require(
                0 < len(files) <= MAX_REPOSITORY_FILES,
                "the verified store inventory is missing or unbounded",
            )
            inventory_bytes = sum(record.size for record in files.values())
            require(
                0 < inventory_bytes <= MAX_FETCHED_BYTES,
                "verified store exceeded its byte bound",
            )
            entries, store_bytes = _hash_store(
                repo_fd, files, directories, cap=MAX_FETCHED_BYTES
            )
            require(
                store_bytes == inventory_bytes,
                "the verified store inventory changed during hashing",
            )
            require(
                _stat_identity(os.fstat(scratch_fd)) == scratch_identity,
                "the private scratch directory changed identity",
            )
            require(
                _stat_identity(os.fstat(repo_fd)) == repository_identity,
                "the scratch repository changed identity",
            )
        finally:
            os.close(repo_fd)
    finally:
        os.close(scratch_fd)
    body = json.dumps(
        [[entry.path, entry.size, entry.sha256] for entry in entries],
        separators=(",", ":"),
    ).encode("utf-8")
    return _VerifiedStoreSnapshot(
        origin=origin,
        revision=revision,
        scratch_path=scratch_path,
        scratch_identity=scratch_identity,
        repository_identity=repository_identity,
        entries=tuple(entries),
        store_bytes=store_bytes,
        store_sha256=sha256_bytes(body),
    )


def _require_sealed_store(proof: object) -> _VerifiedGitStoreProof:
    require(
        type(proof) is _VerifiedGitStoreProof and proof._seal is _PROOF_SEAL,
        "the Git store is not a same-job verifier proof",
    )
    snapshot = proof.snapshot
    require(
        type(snapshot) is _VerifiedStoreSnapshot,
        "the verifier proof snapshot is malformed",
    )
    require(
        isinstance(proof.tree, str) and _HEX40.fullmatch(proof.tree) is not None,
        "the verifier proof tree is not a full object ID",
    )
    require(
        isinstance(snapshot.origin, str) and snapshot.origin != "",
        "the verifier proof origin is malformed",
    )
    require(
        isinstance(snapshot.revision, str)
        and _HEX40.fullmatch(snapshot.revision) is not None,
        "the verifier proof revision is malformed",
    )
    require(
        isinstance(snapshot.scratch_path, str) and snapshot.scratch_path != "",
        "the verifier proof scratch path is malformed",
    )
    require(
        isinstance(snapshot.scratch_identity, tuple)
        and len(snapshot.scratch_identity) == 5,
        "the verifier proof scratch identity is malformed",
    )
    require(
        isinstance(snapshot.repository_identity, tuple)
        and len(snapshot.repository_identity) == 5,
        "the verifier proof repository identity is malformed",
    )
    require(
        isinstance(snapshot.entries, tuple)
        and 0 < len(snapshot.entries) <= MAX_REPOSITORY_FILES,
        "the verifier proof inventory is missing or unbounded",
    )
    total = 0
    for entry in snapshot.entries:
        require(
            type(entry) is _StoreEntry,
            "the verifier proof inventory is malformed",
        )
        require(
            _PACK_FILE.fullmatch(entry.path) is not None
            or entry.path in _ALLOWED_REPOSITORY_FILES
            or _LOOSE_OBJECT.fullmatch(entry.path) is not None,
            "the verifier proof inventory has an inadmissible path",
        )
        require(
            isinstance(entry.size, int) and 0 <= entry.size <= MAX_FETCHED_BYTES,
            "the verifier proof entry size is malformed",
        )
        require(
            isinstance(entry.sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", entry.sha256) is not None,
            "the verifier proof entry digest is malformed",
        )
        total += entry.size
    require(
        total == snapshot.store_bytes and 0 < total <= MAX_FETCHED_BYTES,
        "the verifier proof byte total is malformed",
    )
    require(
        isinstance(snapshot.store_sha256, str)
        and re.fullmatch(r"[0-9a-f]{64}", snapshot.store_sha256) is not None,
        "the verifier proof digest is malformed",
    )
    return proof


def _require_live_store(
    proof: object, *, scratch: Path
) -> _VerifiedGitStoreProof:
    """Require the original scratch store is still alive and byte-identical."""
    sealed = _require_sealed_store(proof)
    snapshot = sealed.snapshot
    require(isinstance(scratch, Path), "the verified scratch path is missing")
    require(
        str(scratch.absolute()) == snapshot.scratch_path,
        "the path is not the original sealed scratch",
    )
    try:
        live = _capture_verified_store(
            scratch,
            scratch / REPOSITORY_NAME,
            origin=snapshot.origin,
            revision=snapshot.revision,
        )
    except OSError as exc:
        raise PreflightError(
            "the sealed scratch store is no longer available"
        ) from exc
    require(
        live == snapshot,
        "the sealed scratch store bytes changed after verification",
    )
    return sealed


def require_verified_git_store(
    proof: object, *, scratch: Path
) -> dict:
    """Accept only the exact verifier-issued proof while its scratch lives.

    The proof is an immutable, verifier-issued object; a mutable result
    mapping, copied record or plain token is never authority.  The returned
    mapping is derived only from the sealed snapshot.  Any origin, revision,
    scratch path, identity or byte mutation fails closed.
    """
    sealed = _require_live_store(proof, scratch=scratch)
    snapshot = sealed.snapshot
    require(
        snapshot.origin == GIT_SOURCE_URL,
        "the sealed store is not the reviewed Git origin",
    )
    require(
        snapshot.revision == GIT_SOURCE_REV,
        "the sealed store is not the reviewed Git revision",
    )
    return {
        "origin": snapshot.origin,
        "revision": snapshot.revision,
        "tree": sealed.tree,
        "store_bytes": snapshot.store_bytes,
        "store_sha256": snapshot.store_sha256,
        "store_entries": len(snapshot.entries),
        "scratch_identity": snapshot.scratch_identity,
        "repository_identity": snapshot.repository_identity,
    }


def read_object_size(
    oid: str, *, repo: Path, scratch: Path, env: dict[str, str], label: str
) -> int:
    output = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "-s",
            oid,
        ],
        cwd=repo,
        env=env,
        label=label,
        max_output=64,
    ).stdout.strip()
    require(
        re.fullmatch(rb"[0-9]{1,12}", output) is not None,
        f"{label} is not a bounded integer",
    )
    return int(output)


def parse_tree_listing(raw: bytes) -> tuple[dict, int]:
    """Parse ``git ls-tree -r -z --full-tree`` output strictly."""
    require(raw != b"", "pinned commit tree listing is empty")
    require(raw.endswith(b"\0"), "tree listing is not NUL-terminated")
    entries: dict[str, dict] = {}
    gitlinks = 0
    for record in raw.split(b"\0")[:-1]:
        meta, separator, path_bytes = record.partition(b"\t")
        require(separator == b"\t", "tree listing record has no path separator")
        parts = meta.split(b" ")
        require(len(parts) == 3, "tree listing record is malformed")
        try:
            mode, kind, oid = (part.decode("ascii") for part in parts)
        except UnicodeDecodeError as exc:
            raise PreflightError("tree listing record is not ASCII") from exc
        require(
            mode in ("100644", "100755", "120000", "160000"),
            "tree listing has an unexpected mode",
        )
        require(
            kind in ("blob", "commit"),
            "tree listing has an unexpected object type",
        )
        require(
            (kind == "commit") == (mode == "160000"),
            "tree listing mode and object type disagree",
        )
        require(
            _HEX40.fullmatch(oid) is not None,
            "tree listing object ID is not a full SHA-1",
        )
        try:
            path = path_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PreflightError("tree listing path is not UTF-8") from exc
        require(
            path != ""
            and not path.startswith("/")
            and "\n" not in path
            and "\r" not in path,
            "tree listing path is not canonical",
        )
        require(path not in entries, "tree listing repeats a path")
        if kind == "commit":
            gitlinks += 1
        entries[path] = {"mode": mode, "type": kind, "oid": oid}
    return entries, gitlinks


def verify_commit_and_tree(
    repo: Path, *, rev: str, scratch: Path, env: dict[str, str]
) -> dict:
    """Rehash raw commit and root tree objects and list the commit tree."""
    require(
        isinstance(rev, str) and _HEX40.fullmatch(rev) is not None,
        "commit pin is not a full 40-character lowercase SHA",
    )
    kind = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "-t",
            rev,
        ],
        cwd=repo,
        env=env,
        label="git cat-file commit type",
        max_output=64,
    ).stdout
    require(kind == b"commit\n", "the pinned object is not a Git commit")
    commit_size = read_object_size(
        rev,
        repo=repo,
        scratch=scratch,
        env=env,
        label="pinned commit object size",
    )
    require(
        commit_size <= MAX_COMMIT_BYTES,
        "pinned commit object exceeded its byte bound",
    )
    commit_raw = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "commit",
            rev,
        ],
        cwd=repo,
        env=env,
        label="git cat-file commit",
        max_output=MAX_COMMIT_BYTES,
    ).stdout
    require(len(commit_raw) == commit_size, "pinned commit object length changed")
    require(
        git_object_id("commit", commit_raw) == rev,
        "pinned commit object does not hash to the pinned revision",
    )
    first_line = commit_raw.split(b"\n", 1)[0]
    match = re.fullmatch(rb"tree ([0-9a-f]{40})", first_line)
    require(match is not None, "pinned commit has no fixed tree header")
    tree = match.group(1).decode("ascii")
    tree_kind = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "-t",
            tree,
        ],
        cwd=repo,
        env=env,
        label="git cat-file tree type",
        max_output=64,
    ).stdout
    require(tree_kind == b"tree\n", "the pinned commit tree is not a Git tree")
    tree_size = read_object_size(
        tree,
        repo=repo,
        scratch=scratch,
        env=env,
        label="root tree object size",
    )
    require(
        tree_size <= MAX_TREE_OBJECT_BYTES,
        "root tree object exceeded its byte bound",
    )
    tree_raw = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "tree",
            tree,
        ],
        cwd=repo,
        env=env,
        label="git cat-file tree",
        max_output=MAX_TREE_OBJECT_BYTES,
    ).stdout
    require(len(tree_raw) == tree_size, "root tree object length changed")
    require(
        git_object_id("tree", tree_raw) == tree,
        "root tree object does not hash to the pinned commit tree",
    )
    resolved = run_git(
        [
            *git_isolation_config(scratch),
            "rev-parse",
            "--verify",
            rev + "^{tree}",
        ],
        cwd=repo,
        env=env,
        label="git rev-parse commit tree",
        max_output=128,
    ).stdout
    require(
        resolved == (tree + "\n").encode("ascii"),
        "git resolved a different tree for the pinned commit",
    )
    listing = run_git(
        [
            *git_isolation_config(scratch),
            "ls-tree",
            "-r",
            "-z",
            "--full-tree",
            rev,
        ],
        cwd=repo,
        env=env,
        label="git ls-tree",
        max_output=MAX_TREE_LIST_BYTES,
    ).stdout
    require(
        len(listing) <= MAX_TREE_LIST_BYTES,
        "tree listing exceeded its byte bound",
    )
    entries, gitlinks = parse_tree_listing(listing)
    require(
        len(entries) <= MAX_TREE_ENTRIES,
        "tree listing exceeded its entry bound",
    )
    return {
        "commit": rev,
        "tree": tree,
        "commit_bytes": commit_size,
        "tree_object_bytes": tree_size,
        "tree_listing_bytes": len(listing),
        "entries": entries,
        "tree_entries": len(entries),
        "gitlinks": gitlinks,
    }


def _strip_manifest_comment(line: str) -> str:
    """Strip a TOML comment outside single-line strings."""
    out: list[str] = []
    in_double = False
    in_single = False
    escaped = False
    for ch in line:
        if in_double:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            continue
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
            continue
        if ch == "#":
            break
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        out.append(ch)
    return "".join(out).strip()


def _advance_manifest_value_state(
    line: str, state: tuple
) -> tuple:
    """Track multi-line arrays/tables and triple-quoted strings on one line."""
    triple, depth = state
    index = 0
    length = len(line)
    in_double = False
    in_single = False
    escaped = False
    while index < length:
        if triple is not None:
            if triple == '"""' and line[index] == "\\":
                index += 2
                continue
            if line.startswith(triple, index):
                triple = None
                index += 3
                continue
            index += 1
            continue
        ch = line[index]
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
            index += 1
            continue
        if in_single:
            if ch == "'":
                in_single = False
            index += 1
            continue
        if ch == "#":
            break
        if line.startswith('"""', index) or line.startswith("'''", index):
            triple = line[index : index + 3]
            index += 3
            continue
        if ch == '"':
            in_double = True
        elif ch == "'":
            in_single = True
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
            if depth < 0:
                raise ManifestRejected("manifest has an unbalanced closing bracket")
        index += 1
    if in_double or in_single:
        raise ManifestRejected("manifest has an unterminated string")
    return triple, depth


def _parse_manifest_string(value: str) -> str:
    """Accept only a plain single-line TOML basic or literal string."""
    if len(value) >= 2 and value[0] == value[-1] == '"':
        inner = value[1:-1]
        require_manifest(
            '"' not in inner and "\\" not in inner,
            "manifest identity uses an unsupported escape",
        )
    elif len(value) >= 2 and value[0] == value[-1] == "'":
        inner = value[1:-1]
        require_manifest("'" not in inner, "manifest identity uses an unsupported escape")
    else:
        raise ManifestRejected("manifest identity is not a plain quoted string")
    require_manifest(
        all(ord(ch) >= 0x20 for ch in inner),
        "manifest identity contains a control character",
    )
    return inner


def parse_manifest_identity(text: str) -> dict:
    """Parse the bounded package/workspace identity subset of a Cargo.toml.

    Only the ``[package]`` name/version (including workspace version
    inheritance) and the root ``[workspace]``/``[workspace.package]`` version
    are extracted.  Every other table is skipped with quote- and bracket-aware
    multi-line tracking; nothing is executed or interpreted beyond this subset.
    """
    current_section = None
    seen_tables: set[str] = set()
    workspace_present = False
    workspace_version = None
    workspace_version_seen = False
    package_name_seen = False
    package_version_seen = False
    package_name = None
    package_version = None
    package_version_inherited = False
    state = (None, 0)
    triple, depth = state
    for raw in text.splitlines():
        if triple is not None or depth > 0:
            triple, depth = _advance_manifest_value_state(raw, (triple, depth))
            continue
        clean = _strip_manifest_comment(raw)
        if not clean:
            continue
        if clean.startswith("["):
            if clean.startswith("[[") and clean.endswith("]]"):
                inner = clean[2:-2].strip()
                require_manifest(
                    inner != "" and "[" not in inner and "]" not in inner,
                    "manifest has a malformed array table header",
                )
                current_section = f"[[{inner}]]"
                continue
            require_manifest(
                clean.endswith("]") and not clean.startswith("[["),
                "manifest has a malformed table header",
            )
            inner = clean[1:-1].strip()
            require_manifest(
                inner != "" and "[" not in inner and "]" not in inner,
                "manifest has a malformed table header",
            )
            require_manifest(
                inner not in seen_tables,
                f"manifest repeats the table: {inner}",
            )
            seen_tables.add(inner)
            current_section = inner
            if inner == "workspace":
                workspace_present = True
            continue
        require_manifest(
            "=" in clean,
            "manifest has a row outside a table without an assignment",
        )
        key, value = clean.split("=", 1)
        key = key.strip()
        value = value.strip()
        require_manifest(key != "", "manifest row has no key")
        triple, depth = _advance_manifest_value_state(raw, (None, 0))
        if current_section == "package":
            if key == "name":
                require_manifest(not package_name_seen, "manifest repeats the name field")
                package_name_seen = True
                parsed = _parse_manifest_string(value)
                require_manifest(
                    _MANIFEST_NAME.fullmatch(parsed) is not None,
                    "manifest package name is not allowed",
                )
                package_name = parsed
            elif key == "version":
                require_manifest(
                    not package_version_seen,
                    "manifest repeats the version field",
                )
                package_version_seen = True
                if _INLINE_WORKSPACE.fullmatch(value) is not None:
                    package_version_inherited = True
                else:
                    package_version = _parse_manifest_string(value)
            elif key == "version.workspace":
                require_manifest(
                    not package_version_seen,
                    "manifest repeats the version field",
                )
                package_version_seen = True
                require_manifest(
                    value in ("true", "false"),
                    "manifest version.workspace is not a boolean",
                )
                package_version_inherited = value == "true"
            # Every other [package] key is ignored; its value is still
            # bracket/triple-quote balanced above.
        elif current_section == "workspace.package":
            if key == "version":
                require_manifest(
                    not workspace_version_seen,
                    "manifest repeats the workspace version field",
                )
                workspace_version_seen = True
                workspace_version = _parse_manifest_string(value)
        elif current_section == "workspace":
            if key == "package.version":
                require_manifest(
                    not workspace_version_seen,
                    "manifest repeats the workspace version field",
                )
                workspace_version_seen = True
                workspace_version = _parse_manifest_string(value)
    require_manifest(
        triple is None and depth == 0,
        "manifest has an unterminated value",
    )
    return {
        "name": package_name,
        "version": package_version,
        "version_inherited": package_version_inherited,
        "workspace": workspace_present,
        "workspace_version": workspace_version,
    }


def read_manifest_blob(
    repo: Path, oid: str, *, path: str, scratch: Path, env: dict[str, str]
) -> bytes:
    label = f"workspace manifest {path}"
    size = read_object_size(oid, repo=repo, scratch=scratch, env=env, label=label)
    require(size <= MAX_MANIFEST_BYTES, f"{label} exceeded its byte bound")
    data = run_git(
        [
            *git_isolation_config(scratch),
            "cat-file",
            "blob",
            oid,
        ],
        cwd=repo,
        env=env,
        label=label,
        max_output=MAX_MANIFEST_BYTES,
    ).stdout
    require(len(data) == size, f"{label} length changed")
    return data


def scan_workspace_manifests(
    repo: Path, entries: dict, *, scratch: Path, env: dict[str, str]
) -> dict:
    """Read only regular-file Cargo.toml blobs; never follow links/submodules."""
    candidates: list[str] = []
    skipped: list[dict] = []
    for path in sorted(entries):
        if path != "Cargo.toml" and not path.endswith("/Cargo.toml"):
            continue
        entry = entries[path]
        if entry["type"] == "blob" and entry["mode"] in ("100644", "100755"):
            candidates.append(path)
        else:
            skipped.append(
                {"path": path, "mode": entry["mode"], "type": entry["type"]}
            )
    require(
        len(candidates) <= MAX_MANIFEST_COUNT,
        "workspace manifest count exceeded its bound",
    )
    require(
        "Cargo.toml" in candidates,
        "pinned commit has no regular root Cargo.toml manifest",
    )
    manifests: dict[str, dict] = {}
    for path in candidates:
        oid = entries[path]["oid"]
        data = read_manifest_blob(repo, oid, path=path, scratch=scratch, env=env)
        record = {
            "blob": oid,
            "sha256": sha256_bytes(data),
            "bytes": len(data),
            "parsed": None,
            "error": None,
        }
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            record["error"] = "manifest is not UTF-8"
        else:
            if text.startswith("\ufeff"):
                text = text[1:]
            try:
                record["parsed"] = parse_manifest_identity(text)
            except ManifestRejected as exc:
                record["error"] = str(exc)[:200]
        manifests[path] = record
    return {"manifests": manifests, "candidates": candidates, "skipped": skipped}


def match_workspace_manifests(
    manifests: dict, packages: list[dict], report: dict
) -> dict:
    """Require every reviewed ledger identity to match one workspace manifest."""
    root = manifests.get("Cargo.toml")
    require(root is not None, "pinned commit has no root Cargo.toml manifest")
    require(
        root["parsed"] is not None,
        "root Cargo.toml manifest could not be parsed: "
        + (root["error"] or "unknown parse error"),
    )
    require(
        root["parsed"]["workspace"] is True,
        "root Cargo.toml is not a Cargo workspace manifest",
    )
    workspace_version = root["parsed"]["workspace_version"]
    resolved: dict[tuple[str, str], list[dict]] = {}
    for path in sorted(manifests):
        record = manifests[path]
        parsed = record["parsed"]
        if parsed is None:
            continue
        name = parsed["name"]
        version = parsed["version"]
        if version is None and parsed["version_inherited"]:
            version = workspace_version
        if name is None or version is None:
            continue
        resolved.setdefault((name, version), []).append(
            {
                "path": path,
                "blob": record["blob"],
                "sha256": record["sha256"],
            }
        )
    matched: list[dict] = []
    for package in packages:
        name = package["name"]
        version = package["version"]
        report["git"]["current"] = {"name": name, "version": version}
        found = resolved.get((name, version), [])
        require(
            len(found) <= 1,
            "multiple workspace manifests match "
            f"{name} {version}: "
            + ", ".join(item["path"] for item in found[:3]),
        )
        require(
            len(found) == 1,
            f"no workspace manifest matches {name} {version} at the pinned commit",
        )
        item = found[0]
        matched.append(
            {
                "name": name,
                "version": version,
                "commit": package["commit"],
                "manifest_path": item["path"],
                "manifest_blob": item["blob"],
                "manifest_sha256": item["sha256"],
            }
        )
        report["git"]["matched"] = len(matched)
    matched.sort(key=lambda package: (package["name"], package["version"]))
    return {
        "matched": matched,
        "workspace_version": workspace_version,
        "root_manifest_sha256": root["sha256"],
    }


def workspace_identity_digest(matched: list[dict]) -> str:
    body = json.dumps(matched, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(body.encode("utf-8"))


def verify_fixed_git_source(
    scratch: Path,
    *,
    url: str,
    rev: str,
    packages: list[dict],
    approved_urls: frozenset,
    approved_revs: frozenset,
    allowed_protocol: str,
    report: dict,
    _capture_store: bool = False,
) -> object:
    """Verify the pinned commit, tree and 18 workspace manifests.

    ``run_intake`` is the only production caller and has already checked the
    origin, pin and package identities against the reviewed ledger.  Tests use
    the same pipeline against a deterministic local ``file://`` fixture origin
    with its own single-entry allowlist and protocol.

    Store capture is an internal opt-in used only by the same-job proof path.
    With the default internal ``_capture_store=False`` no extra inventory,
    hashing or snapshot is performed and the unchanged ``report["git"]`` mapping
    is returned, so the reviewed #60 return, report and scratch removal are not
    altered.  When capture is requested, the store's identity and bytes are
    bound before and after tree/manifest verification and the returned value is
    the immutable verifier proof.
    """
    require(scratch.is_dir(), "scratch root is missing")
    verify_private_dir(scratch)
    env = git_environment(scratch, allowed_protocol=allowed_protocol)
    report["git"] = {
        "url": url,
        "commit": rev,
        "depth": 1,
        "count": len(packages),
        "matched": 0,
        "current": None,
        "retained": False,
    }
    report["stage"] = "fetch"
    repo = init_scratch_repository(scratch, env=env)
    verify_scratch_config(repo, scratch=scratch, env=env)
    fetch_pinned_commit(
        repo,
        url=url,
        rev=rev,
        approved_urls=approved_urls,
        approved_revs=approved_revs,
        scratch=scratch,
        env=env,
    )
    state = verify_repository_state(repo, scratch=scratch, rev=rev, env=env)
    store_before = None
    if _capture_store:
        store_before = _capture_verified_store(
            scratch, repo, origin=url, revision=rev
        )
    report["stage"] = "tree"
    identity = verify_commit_and_tree(repo, rev=rev, scratch=scratch, env=env)
    report["stage"] = "manifest"
    scanned = scan_workspace_manifests(
        repo, identity["entries"], scratch=scratch, env=env
    )
    matched_info = match_workspace_manifests(scanned["manifests"], packages, report)
    unparsed = sorted(
        path
        for path, record in scanned["manifests"].items()
        if record["parsed"] is None
    )
    report["git"].update(
        {
            "tree": identity["tree"],
            "commit_bytes": identity["commit_bytes"],
            "tree_object_bytes": identity["tree_object_bytes"],
            "tree_listing_bytes": identity["tree_listing_bytes"],
            "tree_entries": identity["tree_entries"],
            "gitlinks_ignored": identity["gitlinks"],
            "fetched_bytes": state["fetched_bytes"],
            "pack_bytes": state["pack_bytes"],
            "fetched_objects": state["fetched_objects"],
            "packs": state["packs"],
            "shallow": state["shallow"],
            "refs": state["refs"],
            "hooks_isolated": state["hooks_empty"],
            "manifests_scanned": len(scanned["candidates"]),
            "manifests_skipped_count": len(scanned["skipped"]),
            "manifests_skipped": scanned["skipped"][:16],
            "manifests_unparsed_count": len(unparsed),
            "manifests_unparsed": unparsed[:16],
            "root_workspace": True,
            "workspace_version": matched_info["workspace_version"],
            "root_manifest_sha256": matched_info["root_manifest_sha256"],
            "matched": len(matched_info["matched"]),
            "identity_sha256": workspace_identity_digest(matched_info["matched"]),
            "packages": matched_info["matched"],
            "current": None,
        }
    )
    if not _capture_store:
        return report["git"]
    store_after = _capture_verified_store(
        scratch, repo, origin=url, revision=rev
    )
    require(
        store_before == store_after,
        "the verified store changed during tree and manifest verification",
    )
    return _seal_git_store(store_after, tree=identity["tree"])


def validate_launch(
    environ: dict[str, str],
    *,
    system: str,
    machine: str,
    euid: int,
) -> dict:
    require(system == "Darwin", f"{system}: this intake is macOS-only")
    require(euid != 0, "this intake must not run as root or through sudo")
    require(machine == "arm64", f"{machine}: expected an arm64 hosted runner")
    required = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": REQUIRED_EVENT,
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": REQUIRED_REF,
        "GITHUB_WORKFLOW_REF": WORKFLOW_REF,
        "GITHUB_WORKFLOW": WORKFLOW_NAME,
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
        "RUNNER_ARCH": "ARM64",
    }
    for key, expected in required.items():
        require(
            environ.get(key) == expected,
            f"trusted launch marker mismatch for {key}",
        )
    workflow_sha = environ.get("GITHUB_SHA", "")
    require(
        re.fullmatch(r"[0-9a-f]{64}", workflow_sha) is not None,
        "trusted launch has no full 64-character commit SHA",
    )
    return {
        "repository": REPOSITORY,
        "event": REQUIRED_EVENT,
        "ref": REQUIRED_REF,
        "workflow_ref": WORKFLOW_REF,
        "workflow": WORKFLOW_NAME,
        "github_sha": workflow_sha,
        "runner_environment": "github-hosted",
        "runner_os": "macOS",
        "runner_arch": "ARM64",
        "approved_runner": APPROVED_RUNNER,
        "machine": machine,
        "candidate_sha": None,
        "candidate_code_executed": False,
    }


def remove_scratch(scratch: Path) -> None:
    """Remove only the private scratch tree this run created."""
    require(
        isinstance(scratch, Path)
        and scratch.parent == TEMP_PARENT
        and scratch.name.startswith(SCRATCH_PREFIX)
        and scratch.is_dir()
        and not scratch.is_symlink(),
        "refusing to remove a path that is not this run's scratch directory",
    )
    shutil.rmtree(scratch)


def new_report() -> dict:
    return {
        "schema": 1,
        "kind": "d1-git-source-intake",
        "name": WORKFLOW_NAME,
        "workflow": WORKFLOW_FILE,
        "check": CHECK_NAME,
        "started_at": timestamp(),
        "finished_at": None,
        "status": "running",
        "stage": "launch",
        "reason": "",
        "provenance": {},
        "reuse": {},
        "baseline": {},
        "plan": {},
        "scratch": {},
        "git": {},
        "failure": {},
        "checks": {},
        "limits": [
            "18 Git-pinned GPUI workspace packages at the fixed public commit "
            "only; the 638 registry archives, 3 workspace packages, cold offline "
            "build, lifecycle, cancellation, process cleanup, accounts and the "
            "full 659-package closure remain separate unproved work",
            "no candidate, #17, #31 or #36 execution, git checkout, compilation, "
            "build, cache, sudo, lifecycle, cancellation, publish or deploy",
            "no client config, credentials, real user paths or repo-controlled "
            "hook, script, filter, submodule or asset execution",
            "one depth-1 fetch of only the pinned commit from the fixed HTTPS "
            "origin with redirects refused, no proxy, no credential helper or "
            "askpass prompt, netrc/credential-store use disabled by the empty "
            "environment and cleared helper, HTTP empty and proactive "
            "authentication explicitly disabled (http.emptyAuth=false, "
            "http.proactiveAuth=none), no tags, no submodules, no fallback "
            "origin and only the approved transport protocol",
            "each Git command has a wall-clock deadline, and the workflow job "
            "timeout bounds the run; stdout and stderr are capped while read. "
            "On overflow or timeout, the runner uses bounded waits for the "
            "direct child and fails explicitly if reaping cannot be confirmed. "
            "Errors never echo captured output; the output cap is not a cap on "
            "the fetch transport's pack download. The 256 MiB object-store, "
            "50000-object, 20000-entry tree and 256 KiB manifest bounds are "
            "enforced only on the accepted fetched store before manifest reads. "
            "Process-tree cleanup and cancellation on timeout are not proved",
            "an oversized report falls back to a bounded failed document and "
            "the process exits nonzero even if verification otherwise passed",
            "the commit and root tree object IDs are rehashed from raw object "
            "bytes with Git's SHA-1 object format; the tree ID is recorded, not "
            "independently pinned by the #42 ledger",
            "workspace package manifest identity is the Cargo.toml name and "
            "version at the pinned commit tree; workspace membership, dependency "
            "resolution, build scripts and compilation are not checked",
            "store capture is an internal opt-in proof only and never changes "
            "the default report; it walks only the private 0700 same-user "
            "scratch through checked owned nofollow directory descriptors, so a "
            "same-user process racing that trusted root is outside the "
            "documented assumption and any identity, size or digest change "
            "fails closed",
            "the private 0700 scratch repository is removed after the run; "
            "nothing is retained for a build or cache",
        ],
    }


def write_report(report: dict) -> bool:
    """Write the bounded report; return False when the fallback was used."""
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        text = (
            json.dumps(
                {
                    "schema": 1,
                    "kind": "d1-git-source-intake",
                    "status": "failed",
                    "reason": "report exceeded its reviewed bound",
                },
                sort_keys=True,
            )
            + "\n"
        )
        print(text, end="")
        return False
    print(text, end="")
    return True


def finish(report: dict) -> bool:
    report["finished_at"] = timestamp()
    return write_report(report)


def run_intake(report: dict) -> None:
    report["stage"] = "reuse"
    report["reuse"] = verify_baseline_pins()
    report["checks"]["reuse_pins"] = True

    report["stage"] = "baseline"
    ledger = verify_reviewed_baseline()
    report["baseline"] = {
        "lock_sha256": ledger["lock_sha256"],
        "ledger_sha256": ledger["ledger_sha256"],
        "counts": ledger["counts"],
        "origins": ledger["origins"],
        "git_packages": REVIEWED_COUNTS["git"],
    }
    report["checks"]["baseline_pins"] = True
    report["checks"]["reviewed_lock"] = True

    report["stage"] = "plan"
    ledger_origins = ledger["origins"]["git"]
    require(
        isinstance(ledger_origins, list) and len(ledger_origins) == 1,
        "reviewed ledger does not name exactly one Git origin",
    )
    url = require_approved_git_source_url(ledger_origins[0]["url"])
    rev = require_approved_git_pin(ledger_origins[0]["rev"])
    packages = plan_git_packages(ledger)
    report["plan"] = {
        "count": len(packages),
        "origin": url,
        "commit": rev,
        "set_sha256": git_packages_digest(packages),
    }
    report["checks"]["git_count"] = True
    report["checks"]["origin_verified"] = True
    report["checks"]["pin_verified"] = True

    report["stage"] = "scratch"
    require(
        TEMP_PARENT.is_dir() and not TEMP_PARENT.is_symlink(),
        "the fixed Darwin temp parent is missing",
    )
    scratch = Path(tempfile.mkdtemp(prefix=SCRATCH_PREFIX, dir=str(TEMP_PARENT)))
    removed = False
    try:
        scratch_identity = verify_private_dir(scratch)
        create_scratch_layout(scratch)
        report["scratch"] = {
            "parent": "fixed Darwin temp parent",
            "private": True,
            "dirs": ["hooks", "home", "template", "tmp"],
            "identity": scratch_identity,
        }
        report["stage"] = "fetch"
        verify_fixed_git_source(
            scratch,
            url=url,
            rev=rev,
            packages=packages,
            approved_urls=APPROVED_GIT_SOURCE_URLS,
            approved_revs=APPROVED_GIT_SOURCE_REVS,
            allowed_protocol="https",
            report=report,
        )
        require(
            verify_private_dir(scratch) == scratch_identity,
            "scratch root changed during verification",
        )
        report["checks"]["origin_allowlisted"] = True
        report["checks"]["fixed_depth_one_fetch"] = True
        report["checks"]["no_refs_or_fetch_head"] = True
        report["checks"]["hooks_isolated"] = True
        report["checks"]["no_submodules_followed"] = True
        report["checks"]["fetch_bounds"] = True
        report["checks"]["commit_object_rehashed"] = True
        report["checks"]["tree_object_rehashed"] = True
        report["checks"]["workspace_manifest_identity"] = True
    finally:
        remove_scratch(scratch)
        removed = not scratch.exists()
    require(removed, "the private scratch repository was not removed")
    report["git"]["scratch_removed"] = True
    report["git"]["retained"] = False
    report["checks"]["scratch_removed"] = True
    report["stage"] = "complete"
    report["status"] = "passed"
    report["reason"] = (
        "the exact 18 Git-pinned GPUI workspace packages named by the reviewed "
        "#42 ledger were verified at the pinned commit from the fixed public "
        "origin: one depth-1 fetch, no tags, no submodules, no redirects, no "
        "proxy or credentials, empty hooks, commit and tree objects rehashed "
        "from raw bytes, and every ledger name and version matched exactly one "
        "workspace Cargo.toml in the pinned commit tree; the private scratch "
        "repository was removed"
    )


def main(
    argv: list[str] | None = None,
    *,
    system: str | None = None,
    machine: str | None = None,
    euid: int | None = None,
    environ: dict[str, str] | None = None,
) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    system = platform_module.system() if system is None else system
    machine = platform_module.machine() if machine is None else machine
    euid = os.geteuid() if euid is None else euid
    environ = dict(os.environ) if environ is None else environ
    report = new_report()
    exit_code = EXIT_FAILED
    try:
        require(not argv, "git source intake takes no arguments")
        provenance = validate_launch(
            environ, system=system, machine=machine, euid=euid
        )
        report["provenance"] = provenance
        report["checks"]["launch"] = True
        run_intake(report)
        exit_code = EXIT_OK
    except Exception as exc:  # Fail closed as a bounded report, never a traceback.
        report["status"] = "failed"
        message = f"{type(exc).__name__}: {exc}"[:MAX_FAILURE_MESSAGE]
        git_info = report.get("git")
        current = None
        matched = 0
        count = REVIEWED_COUNTS["git"]
        if isinstance(git_info, dict):
            candidate = git_info.get("current")
            if isinstance(candidate, dict):
                current = {
                    "name": candidate.get("name"),
                    "version": candidate.get("version"),
                }
            matched = git_info.get("matched", 0)
            count = git_info.get("count", count)
        report["failure"] = {
            "error": type(exc).__name__,
            "message": message,
            "package": current,
            "matched": matched,
            "count": count,
        }
        prefix = message[: MAX_FAILURE_MESSAGE // 2]
        detail = prefix
        if current is not None:
            detail = (
                f"{prefix} [package {current['name']} {current['version']}; "
                f"matched {matched} of {count}]"
            )
        report["reason"] = detail[:MAX_FAILURE_MESSAGE]
        exit_code = EXIT_FAILED
    finally:
        if not finish(report):
            exit_code = EXIT_FAILED
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
