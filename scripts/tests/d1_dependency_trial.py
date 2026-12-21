#!/usr/bin/env python3
"""Trusted fixture download/vendor/offline-boundary trial (Round 4 A2).

This is the second, independently reviewable Round 4 A slice.  It is *not* the
D1 candidate gate and it does not build Alloto.  It reuses the pinned #40
toolchain verification and exercises the reviewed two-package fixture closure
only: one crates.io package (``cfg-if`` 1.0.0) and one local Git package.

The trial proves, for that fixture only:

* the exact #40 toolchain and #42 inventory bytes are checked before either
  module is imported or executed;
* the reviewed fixture bytes and deterministic local Git commit/tree were
  independently reproduced from the checked-in sources;
* the reviewed ``Cargo.toml``, ``Cargo.lock``, ``.cargo/config.toml`` and local
  Git repository are materialized in a private scratch tree and frozen before
  any network step;
* a fixed-origin downloader fetches only the pinned toolchain and crate inputs,
  rejects redirects before following them, and checks their reviewed SHA-256;
* a fresh sanitized vendor source is reconstructed from the verified crate
  archive and the verified local Git input, authenticated, and read-only to the
  build;
* a sanitized read-only build config maps crates-io and the exact local Git
  source to that vendor directory, and the build profiles deny data reads of
  ambient .cargo configs, except for the exact reviewed fixture config;
* the frozen source, vendor source, build config and toolchain are re-verified
  immediately before the build;
* the locked builds and the fixture binary run under native OS network denial;
  the toolchain's version-only ``cargo -V`` probe is unsandboxed;
* a second build in the same frozen context, with the Git package present but
  ``cfg-if`` absent, fails with Cargo's exact offline diagnostic for missing
  ``cfg-if`` in the directory source replacing crates.io; and
* the #42 pinned Alloto dependency inventory is recorded as the baseline
  handoff, without building or running Alloto.

The full 659-package Alloto closure, the #31 gate, the #36 candidate runner,
process-tree cleanup, cancellation, accounts, sudo, publish and deploy remain
out of scope.  A hosted run is required; this script refuses to do anything
outside the exact GitHub-hosted ``main`` dispatch context.

Pins are carried from the reviewed #36 fixture draft (a289f9a).  The fixture
source hashes, registry checksum and local Git commit/tree are checked before
use.  See scripts/tests/README.md.
"""

from __future__ import annotations

import argparse
import ctypes
import errno
import gzip
import hashlib
import io
import json
import os
import platform as platform_module
import re
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import types
import urllib.request
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

EXIT_OK = 0
EXIT_FAILED = 1

REPOSITORY = "alloto-ai/alloto-desktop"
WORKFLOW_FILE = "d1-dependency-trial.yml"
WORKFLOW_NAME = "d1-dependency-trial"
CHECK_NAME = "dependency-trial"
REQUIRED_REF = "refs/heads/main"
REQUIRED_EVENT = "workflow_dispatch"
WORKFLOW_REF = f"{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@{REQUIRED_REF}"
APPROVED_RUNNER = "macos-15"

# Exact reuse pins.  These bytes must be checked before the modules are
# imported or executed; a change needs a separate review.
TOOLCHAIN_MODULE_SHA256 = (
    "adc9806c765f292115b0210803e303c148378954e2be6a0fefbb37b24651f990"
)
INVENTORY_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)


class PreflightError(RuntimeError):
    """A required prerequisite or proof failed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PreflightError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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


def find_pinned_toolchain_module() -> Path:
    matches = sorted(HERE.glob("d1_toolchain_*.py"))
    require(
        len(matches) == 1,
        "expected exactly one reviewed #40 toolchain module",
    )
    return matches[0]


_toolchain_module_path = find_pinned_toolchain_module()
_inventory_module_path = HERE / "d1_dependency_inputs.py"
toolchain = load_verified_module(
    _toolchain_module_path.stem,
    _toolchain_module_path,
    TOOLCHAIN_MODULE_SHA256,
)
inventory = load_verified_module(
    _inventory_module_path.stem,
    _inventory_module_path,
    INVENTORY_MODULE_SHA256,
)

TOOLCHAIN_RUST_VERSION = "1.100.1"
TOOLCHAIN_HOST_TRIPLE = "aarch64-apple-darwin"
TOOLCHAIN_RUSTC_COMMIT = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"
TOOLCHAIN_CARGO_COMMIT = "3acc79c0c841844675bc53a605922dbfc441e750"
TOOLCHAIN_CHANNEL_SHA256 = (
    "5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273"
)
TOOLCHAIN_ARCHIVE_SHA256 = (
    "d3ef86b9c27587497485824d8d485146c6759041c6f343e81f962213b3ea6752"
)
TOOLCHAIN_COMPONENTS = ("rustc", f"rust-std-{TOOLCHAIN_HOST_TRIPLE}", "cargo")

REVIEWED_LOCK_SHA256 = (
    "4773def655a0a67b3dd2ef7e14b1f54540ea3d027ea43f1492ee4e4859f3574f"
)
REVIEWED_LEDGER_SHA256 = (
    "4800c3824a1c0eb1afe39827f0d35a63ad14dcc641d44b5b8989f7b3514cd482"
)

# Reviewed fixture pins.  The fixture is the fixed #36 synthetic closure:
# cfg-if 1.0.0 from crates.io and a deterministic local Git package.
FIXTURE_FILES = {
    "Cargo.toml.in": (
        "08e2fd207ae1bb6c1e913a104bcf4e050e8bedd7b754de794c54aa80ef04d34c"
    ),
    "Cargo.lock.in": (
        "70b8cba94c3d7f2cac91c3dc08a5ddd31e34a50288382d2cd2da62bfd4f3d958"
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
    "cargo-config.toml": (
        "6900d87c528f5a132ba66134ecec32f41a7e25bf235aa64db92d3b5a27fb2cf9"
    ),
}
FIXTURE_DIR = HERE / "fixtures" / "dependency-trial"
GIT_FIXTURE_COMMIT = "df71bbd10f27845f2e9547c8ef90b61da22e8257"
GIT_FIXTURE_TREE = "91cf1d3f4d0d4a63a01bdfada3c873d72ac95510"
FIXTURE_GIT_AUTHOR_NAME = "Alloto Preflight"
FIXTURE_GIT_AUTHOR_EMAIL = (
    "preflight@example.invalid"
)
FIXTURE_GIT_DATE = "2000-01-01T00:00:00Z"
FIXTURE_GIT_MESSAGE = "fixture v1"

REGISTRY_NAME = "cfg-if"
REGISTRY_VERSION = "1.0.0"
REGISTRY_CHECKSUM = (
    "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"
)
REGISTRY_SOURCE_SHA256 = (
    "54b0f108b0dc48a077c52c0bcd22b64ef4de083e5e2b7d405e50ae4d78224f1b"
)
CRATE_URL = (
    f"https://static.crates.io/crates/{REGISTRY_NAME}/"
    f"{REGISTRY_NAME}-{REGISTRY_VERSION}.crate"
)
APPROVED_DOWNLOAD_URLS = (
    toolchain.RUST_CHANNEL_URL, toolchain.RUST_ARCHIVE_URL, CRATE_URL,
)
MAX_CRATE_BYTES = 4 * 1024 * 1024
# Decoded extraction bounds.  The authenticated compressed snapshot is bounded
# by MAX_RETAINED_ARCHIVE_BYTES; the decoded tar stream (headers, long names,
# PAX metadata, padding and member data), each regular file, the cumulative
# regular file bytes and the member count are bounded before any allocation.
MAX_CRATE_DECODED_BYTES = 256 * 1024 * 1024
MAX_CRATE_MEMBER_BYTES = 64 * 1024 * 1024
MAX_CRATE_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_CRATE_MEMBERS = 32768
CRATE_READ_CHUNK = 64 * 1024
# The #75 retained-registry sink publishes each verified archive under the same
# 64 MiB per-file and 2 GiB total bounds it enforced in memory.
MAX_RETAINED_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_RETAINED_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
RENAME_EXCL = 0x00000004
RENAME_NOFOLLOW_ANY = 0x00000010
STAGE_ATTEMPTS = 4
VENDOR_COMMENT = (
    "This file only protects against accidental modifications. It is not a "
    "security mechanism and does not protect against malicious changes."
)

MAX_CHANNEL_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_INSTALL_OUTPUT = 2 * 1024 * 1024
MAX_BUILD_OUTPUT = 8 * 1024 * 1024
MAX_RUN_OUTPUT = 64 * 1024
MAX_NEGATIVE_OUTPUT = 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024
BUILD_TIMEOUT = 900
NEGATIVE_TIMEOUT = 120
INSTALL_TIMEOUT = 900

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
GIT_BIN = Path("/usr/bin/git")
TEMP_PARENT = Path("/private/var/tmp")
TRUSTED_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

HARNESS_SOURCE = """\
# Standalone loopback control harness for the dependency trial sandbox.
import socket
import sys


def main():
    port = int(sys.argv[-1])
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(1.0)
        sock.connect(("127.0.0.1", port))
    except PermissionError as exc:
        print(f"denied:{exc.errno}")
        return 3
    except OSError as exc:
        print(f"error:{exc.errno}")
        return 4
    else:
        print("connected")
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
"""


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    with open(path, "rb") as handle:
        return sha256_stream(handle)


def sha256_stream(handle) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: handle.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def copy_pinned(source: Path, destination: Path, expected: str, label: str) -> str:
    data = source.read_bytes()
    actual = sha256_bytes(data)
    require(actual == expected, f"reviewed fixture source changed: {label}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(data)
    os.chmod(destination, 0o644)
    return actual


def canonical_json(document: dict) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def quote_profile_path(path: Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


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


def _open_private_root(path: Path, *, label: str) -> dict:
    """Bind a path to an open directory identity without following links."""
    path = Path(path)
    try:
        identity = verify_private_dir(path)
    except OSError as exc:
        raise PreflightError(f"{label} is missing or unsafe") from exc
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PreflightError(
            f"{label} is not accessible without following links"
        ) from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISDIR(info.st_mode), f"{label} is not a directory")
        require(info.st_uid == os.geteuid(), f"{label} has an unexpected owner")
        require(info.st_mode & 0o077 == 0, f"{label} is not private")
        require(
            (info.st_dev, info.st_ino) == (identity["dev"], identity["ino"]),
            f"{label} changed while it was opened",
        )
    except BaseException:
        os.close(descriptor)
        raise
    return {"path": path, "fd": descriptor, "identity": identity}


def _verify_private_root(root: dict) -> None:
    """Re-check that the bound descriptor and its pathname are still trusted."""
    info = os.fstat(root["fd"])
    identity = root["identity"]
    require(stat.S_ISDIR(info.st_mode), "trusted root is not a directory")
    require(info.st_uid == os.geteuid(), "trusted root has an unexpected owner")
    require(info.st_mode & 0o077 == 0, "trusted root is not private")
    require(
        (info.st_dev, info.st_ino) == (identity["dev"], identity["ino"]),
        "trusted root changed",
    )
    require(
        stat.S_IMODE(info.st_mode) == identity["mode"],
        "trusted root mode changed",
    )
    try:
        current = verify_private_dir(root["path"])
    except OSError as exc:
        raise PreflightError("trusted root path is missing or unsafe") from exc
    require(
        (current["dev"], current["ino"]) == (identity["dev"], identity["ino"]),
        "trusted root path changed",
    )


def _close_private_root(root: dict) -> None:
    descriptor = root.get("fd", -1)
    if descriptor >= 0:
        root["fd"] = -1
        try:
            os.close(descriptor)
        except OSError:
            pass


def _entry_exists(root: dict, name: str) -> bool:
    require(
        isinstance(name, str)
        and name not in ("", ".", "..")
        and "/" not in name
        and "\x00" not in name,
        "unsafe directory entry name",
    )
    try:
        os.stat(name, dir_fd=root["fd"], follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError as exc:
        raise PreflightError(
            f"directory entry could not be checked: {name}"
        ) from exc
    return True


def _create_stage_directory(root: dict, prefix: str) -> str:
    _verify_private_root(root)
    require(
        re.fullmatch(r"[a-z0-9-]+", prefix) is not None,
        "unsafe staging prefix",
    )
    for _ in range(STAGE_ATTEMPTS):
        name = f".{prefix}-{os.urandom(16).hex()}.stage"
        try:
            os.mkdir(name, 0o700, dir_fd=root["fd"])
        except FileExistsError:
            continue
        except OSError as exc:
            raise PreflightError(
                f"could not create a private {prefix} stage"
            ) from exc
        try:
            os.chmod(name, 0o700, dir_fd=root["fd"])
            info = os.stat(name, dir_fd=root["fd"], follow_symlinks=False)
            require(stat.S_ISDIR(info.st_mode), f"{prefix} stage is not a directory")
            require(
                info.st_uid == os.geteuid(),
                f"{prefix} stage has an unexpected owner",
            )
            require(
                info.st_mode & 0o077 == 0,
                f"{prefix} stage is not private",
            )
        except BaseException:
            try:
                os.rmdir(name, dir_fd=root["fd"])
            except OSError:
                pass
            raise
        return name
    raise PreflightError(f"could not allocate a private {prefix} stage")


def _discard_stage(root: dict, stage_name: str) -> None:
    try:
        force_rmtree(root["path"] / stage_name)
    except OSError:
        pass


def rename_exclusive(
    source_fd: int,
    source_name: str,
    destination_fd: int,
    destination_name: str,
    *,
    label: str,
) -> None:
    """Publish a directory entry atomically without replacing an existing one.

    Darwin's ``renameatx_np`` with ``RENAME_EXCL`` refuses every existing
    destination (including an empty directory or a symlink), and
    ``RENAME_NOFOLLOW_ANY`` rejects link components in either name.  If the
    platform or filesystem cannot provide that primitive, this fails closed
    instead of falling back to a replacing rename.
    """
    for name in (source_name, destination_name):
        require(
            isinstance(name, str)
            and name not in ("", ".", "..")
            and "/" not in name
            and "\x00" not in name,
            f"{label} has an unsafe directory entry name",
        )
    if sys.platform != "darwin":
        raise PreflightError(
            "exclusive directory publication is only supported on Darwin"
        )
    try:
        library = ctypes.CDLL(None, use_errno=True)
        function = library.renameatx_np
    except (AttributeError, OSError) as exc:
        raise PreflightError(
            "exclusive directory publication primitive is unavailable"
        ) from exc
    function.argtypes = [
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_int,
        ctypes.c_char_p,
        ctypes.c_uint,
    ]
    function.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = function(
        source_fd,
        os.fsencode(source_name),
        destination_fd,
        os.fsencode(destination_name),
        RENAME_EXCL | RENAME_NOFOLLOW_ANY,
    )
    if result != 0:
        error = ctypes.get_errno()
        if error in (errno.EEXIST, errno.ENOTEMPTY):
            raise PreflightError(
                f"{label} already exists; refusing to overwrite"
            )
        raise PreflightError(
            f"exclusive publication failed for {label}: {os.strerror(error)}"
        )


def _publish_staged_directory(
    root: dict,
    stage_name: str,
    destination_name: str,
    *,
    label: str,
) -> None:
    _verify_private_root(root)
    require(
        not _entry_exists(root, destination_name),
        f"{label} already exists",
    )
    info = os.stat(stage_name, dir_fd=root["fd"], follow_symlinks=False)
    require(stat.S_ISDIR(info.st_mode), f"{label} stage is not a directory")
    require(
        info.st_uid == os.geteuid(),
        f"{label} stage has an unexpected owner",
    )
    rename_exclusive(
        root["fd"], stage_name, root["fd"], destination_name, label=label
    )


def _read_archive_snapshot(path: Path, *, label: str) -> bytes:
    """Read one bounded regular archive into memory without following links."""
    require(isinstance(path, Path), f"{label} is not a path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PreflightError(f"{label} is missing or unsafe") from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode), f"{label} is not a regular file")
        require(
            info.st_size <= MAX_RETAINED_ARCHIVE_BYTES,
            f"{label} exceeds its byte bound",
        )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(
                descriptor,
                min(
                    1024 * 1024,
                    MAX_RETAINED_ARCHIVE_BYTES - total + 1,
                ),
            )
            if chunk == b"":
                break
            total += len(chunk)
            require(
                total <= MAX_RETAINED_ARCHIVE_BYTES,
                f"{label} exceeds its byte bound",
            )
            chunks.append(chunk)
        require(
            total == info.st_size,
            f"{label} changed while it was read",
        )
        return b"".join(chunks)
    finally:
        os.close(descriptor)


class _BoundedDecodedStream:
    """Read-only wrapper that refuses to yield more than its decoded budget."""

    def __init__(self, stream, *, limit: int, label: str) -> None:
        self._stream = stream
        self._limit = limit
        self._remaining = limit
        self._label = label

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            wanted = self._remaining + 1
        else:
            wanted = min(size, self._remaining + 1)
        if wanted <= 0:
            wanted = 1
        chunk = self._stream.read(wanted)
        if not chunk:
            return b""
        if len(chunk) > self._remaining:
            raise PreflightError(
                f"{self._label} exceeded its decoded byte budget"
            )
        self._remaining -= len(chunk)
        return chunk


def validate_launch(
    environ: dict[str, str],
    *,
    system: str,
    machine: str,
    euid: int,
) -> dict:
    require(system == "Darwin", f"{system}: this trial is macOS-only")
    require(euid != 0, "this trial must not run as root or through sudo")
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


def verify_module_pins() -> dict:
    toolchain_path = Path(toolchain.__file__).resolve()
    require(
        sha256_file(toolchain_path) == TOOLCHAIN_MODULE_SHA256,
        "the reviewed #40 toolchain module changed",
    )
    inventory_path = Path(inventory.__file__).resolve()
    require(
        sha256_file(inventory_path) == INVENTORY_MODULE_SHA256,
        "the reviewed #42 inventory module changed",
    )
    require(
        toolchain.RUST_VERSION == TOOLCHAIN_RUST_VERSION,
        "#40 toolchain release pin changed",
    )
    require(
        toolchain.HOST_TRIPLE == TOOLCHAIN_HOST_TRIPLE,
        "#40 toolchain host pin changed",
    )
    require(
        toolchain.RUSTC_COMMIT == TOOLCHAIN_RUSTC_COMMIT,
        "#40 rustc commit pin changed",
    )
    require(
        toolchain.CARGO_COMMIT == TOOLCHAIN_CARGO_COMMIT,
        "#40 cargo commit pin changed",
    )
    require(
        toolchain.RUST_CHANNEL_SHA256 == TOOLCHAIN_CHANNEL_SHA256,
        "#40 channel hash pin changed",
    )
    require(
        toolchain.RUST_ARCHIVE_SHA256 == TOOLCHAIN_ARCHIVE_SHA256,
        "#40 archive hash pin changed",
    )
    require(
        toolchain.REQUIRED_COMPONENTS == TOOLCHAIN_COMPONENTS,
        "#40 component set changed",
    )
    require(
        inventory.REVIEWED_LOCK_SHA256 == REVIEWED_LOCK_SHA256,
        "#42 reviewed lock pin changed",
    )
    require(
        inventory.REVIEWED_LEDGER_SHA256 == REVIEWED_LEDGER_SHA256,
        "#42 reviewed ledger pin changed",
    )
    return {
        "toolchain_module_sha256": TOOLCHAIN_MODULE_SHA256,
        "inventory_module_sha256": INVENTORY_MODULE_SHA256,
        "rust_version": toolchain.RUST_VERSION,
        "host": toolchain.HOST_TRIPLE,
        "rustc_commit": toolchain.RUSTC_COMMIT,
        "cargo_commit": toolchain.CARGO_COMMIT,
        "channel_sha256": toolchain.RUST_CHANNEL_SHA256,
        "archive_sha256": toolchain.RUST_ARCHIVE_SHA256,
        "components": list(toolchain.REQUIRED_COMPONENTS),
    }


def verify_fixture_sources(fixtures: Path) -> dict:
    require(fixtures.is_dir(), "the reviewed fixture directory is missing")
    checked: dict[str, str] = {}
    for relative, expected in FIXTURE_FILES.items():
        path = fixtures / relative
        require(path.is_file(), f"reviewed fixture file is missing: {relative}")
        require(not path.is_symlink(), f"reviewed fixture file is a link: {relative}")
        actual = sha256_file(path)
        require(actual == expected, f"reviewed fixture source changed: {relative}")
        checked[relative] = actual
    allowed = set(FIXTURE_FILES) | {".gitattributes"}
    for path in sorted(fixtures.rglob("*")):
        relative = path.relative_to(fixtures).as_posix()
        if path.is_dir():
            continue
        require(relative in allowed, f"unexpected fixture source: {relative}")
        require(not path.is_symlink(), f"unexpected fixture link: {relative}")
    return checked


def git_environment(base: Path) -> dict[str, str]:
    env = toolchain.clean_environment(base)
    env.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_DEFAULT_HASH": "sha1",
            "GIT_OPTIONAL_LOCKS": "0",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_AUTHOR_NAME": FIXTURE_GIT_AUTHOR_NAME,
            "GIT_AUTHOR_EMAIL": FIXTURE_GIT_AUTHOR_EMAIL,
            "GIT_COMMITTER_NAME": FIXTURE_GIT_AUTHOR_NAME,
            "GIT_COMMITTER_EMAIL": FIXTURE_GIT_AUTHOR_EMAIL,
            "GIT_AUTHOR_DATE": FIXTURE_GIT_DATE,
            "GIT_COMMITTER_DATE": FIXTURE_GIT_DATE,
        }
    )
    return env


def run_git(
    argv: list[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    label: str,
    timeout: int = 60,
    max_output: int = 8192,
) -> subprocess.CompletedProcess:
    require(GIT_BIN.is_file(), "the reviewed Git binary is missing")
    return toolchain.run_checked(
        [GIT_BIN, *argv],
        cwd=cwd,
        env=env,
        timeout=timeout,
        label=label,
        max_output=max_output,
    )


def initialize_git_fixture(
    *,
    source: Path,
    destination: Path,
    base: Path,
) -> dict:
    require(not destination.exists(), "Git fixture destination already exists")
    destination.mkdir(mode=0o700)
    (destination / "src").mkdir(mode=0o700)
    copy_pinned(
        source / "Cargo.toml",
        destination / "Cargo.toml",
        FIXTURE_FILES["git-dep/Cargo.toml"],
        "git-dep/Cargo.toml",
    )
    copy_pinned(
        source / "src/lib.rs",
        destination / "src/lib.rs",
        FIXTURE_FILES["git-dep/src/lib.rs"],
        "git-dep/src/lib.rs",
    )
    env = git_environment(base)
    commands = (
        (["init", "-q", "-b", "main", "--object-format=sha1"], "git init"),
        (["add", "Cargo.toml", "src/lib.rs"], "git add"),
        (["commit", "-q", "-m", FIXTURE_GIT_MESSAGE], "git commit"),
        (["rev-parse", "HEAD"], "git rev-parse HEAD"),
        (["rev-parse", "HEAD^{tree}"], "git rev-parse tree"),
        (["status", "--porcelain"], "git status"),
    )
    outputs: list[str] = []
    for argv, label in commands:
        result = run_git(argv, cwd=destination, env=env, label=label)
        outputs.append(result.stdout.strip())
    commit, tree, status = outputs[-3], outputs[-2], outputs[-1]
    require(commit == GIT_FIXTURE_COMMIT, "local Git fixture commit changed")
    require(tree == GIT_FIXTURE_TREE, "local Git fixture tree changed")
    require(status == "", "local Git fixture is not clean")
    source_hashes = {
        "Cargo.toml": sha256_file(destination / "Cargo.toml"),
        "src/lib.rs": sha256_file(destination / "src/lib.rs"),
    }
    require(
        source_hashes["Cargo.toml"] == FIXTURE_FILES["git-dep/Cargo.toml"],
        "local Git fixture Cargo.toml changed",
    )
    require(
        source_hashes["src/lib.rs"] == FIXTURE_FILES["git-dep/src/lib.rs"],
        "local Git fixture lib.rs changed",
    )
    return {
        "commit": commit,
        "tree": tree,
        "clean": True,
        "source_sha256": source_hashes,
        "url_scheme": "file",
    }


def verify_git_repository(repo: Path, *, base: Path) -> dict:
    env = git_environment(base)
    commit = run_git(
        ["rev-parse", "HEAD"], cwd=repo, env=env, label="git rev-parse"
    ).stdout.strip()
    tree = run_git(
        ["rev-parse", "HEAD^{tree}"], cwd=repo, env=env, label="git rev-parse tree"
    ).stdout.strip()
    require(commit == GIT_FIXTURE_COMMIT, "local Git fixture HEAD changed")
    require(tree == GIT_FIXTURE_TREE, "local Git fixture tree changed")
    return {"commit": commit, "tree": tree, "clean": True}


def parse_manifest(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current: str | None = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = line[1:-1].strip()
            require(current not in sections, "manifest repeats a section")
            sections[current] = {}
            continue
        require(current is not None, "manifest field is outside a section")
        require("=" in line, "manifest row has no assignment")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        require(key != "", "manifest row has no key")
        require(key not in sections[current], "manifest repeats a field")
        sections[current][key] = value
    return sections


def unquote_manifest_value(value: str) -> str:
    require(
        len(value) >= 2 and value[0] == '"' and value[-1] == '"',
        "manifest value is not a quoted string",
    )
    inner = value[1:-1]
    require('"' not in inner and "\\" not in inner, "unsupported manifest escape")
    return inner


def render_manifest(template: Path, *, git_url: str, destination: Path) -> dict:
    data = template.read_bytes()
    require(
        sha256_bytes(data) == FIXTURE_FILES["Cargo.toml.in"],
        "reviewed manifest template changed",
    )
    text = data.decode("utf-8")
    require(text.count("@GIT_URL@") == 1, "manifest URL placeholder changed")
    require(text.count("@GIT_REV@") == 1, "manifest revision placeholder changed")
    text = text.replace("@GIT_URL@", git_url).replace(
        "@GIT_REV@", GIT_FIXTURE_COMMIT
    )
    require("@GIT_" not in text, "manifest has an unresolved placeholder")
    destination.write_text(text, encoding="utf-8")
    os.chmod(destination, 0o644)
    sections = parse_manifest(text)
    require(
        set(sections) == {"package", "dependencies", "[bin]"},
        "manifest section set changed",
    )
    package = sections["package"]
    require(
        set(package) == {"name", "version", "edition", "publish"},
        "manifest package fields changed",
    )
    require(
        unquote_manifest_value(package["version"]) == "0.1.0",
        "manifest package version changed",
    )
    require(
        unquote_manifest_value(package["edition"]) == "2021",
        "manifest edition changed",
    )
    require(package["publish"] == "false", "fixture must not be publishable")
    dependencies = sections["dependencies"]
    require(
        set(dependencies) == {"cfg-if", "alloto-preflight-git"},
        "manifest dependency set changed",
    )
    require(
        unquote_manifest_value(dependencies["cfg-if"]) == f"={REGISTRY_VERSION}",
        "manifest registry pin changed",
    )
    git_value = dependencies[
        "alloto-preflight-git"
    ]
    git_match = re.fullmatch(
        r'\{\s*git\s*=\s*"([^"]+)"\s*,\s*rev\s*=\s*"([0-9a-f]{40})"\s*\}',
        git_value,
    )
    require(git_match is not None, "manifest Git dependency is not a strict table")
    require(git_match.group(1) == git_url, "manifest Git URL changed")
    require(
        git_match.group(2) == GIT_FIXTURE_COMMIT,
        "manifest Git revision changed",
    )
    bin_section = sections["[bin]"]
    require(
        set(bin_section) == {"name", "path"},
        "manifest binary fields changed",
    )
    require(
        unquote_manifest_value(bin_section["path"]) == "src/main.rs",
        "fixture binary path changed",
    )
    return {
        "root_name": unquote_manifest_value(package["name"]),
        "bin_name": unquote_manifest_value(bin_section["name"]),
        "git_name": "alloto-preflight-git",
        "git_url": git_url,
        "git_rev": GIT_FIXTURE_COMMIT,
        "rendered_sha256": sha256_file(destination),
    }


def render_lock(template: Path, *, git_url: str, destination: Path) -> str:
    data = template.read_bytes()
    require(
        sha256_bytes(data) == FIXTURE_FILES["Cargo.lock.in"],
        "reviewed lock template changed",
    )
    text = data.decode("utf-8")
    require(text.count("@GIT_URL@") == 1, "lock URL placeholder changed")
    require(
        text.count(GIT_FIXTURE_COMMIT) == 2,
        "lock does not carry the reviewed Git revision twice",
    )
    text = text.replace("@GIT_URL@", git_url)
    require("@GIT_URL@" not in text, "lock has an unresolved placeholder")
    destination.write_text(text, encoding="utf-8")
    os.chmod(destination, 0o644)
    return text


def verify_lock_document(
    text: str,
    *,
    git_url: str,
    root_name: str,
    git_name: str,
) -> dict:
    try:
        format_version, packages = inventory.parse_lock_document(text)
    except inventory.LedgerRejected as exc:
        raise PreflightError(f"fixture lock was rejected: {exc}") from exc
    require(format_version == 4, "fixture lock format changed")
    require(len(packages) == 3, "fixture lock package count changed")
    by_name: dict[str, dict] = {}
    for entry in packages:
        name = entry.get("name")
        require(isinstance(name, str) and name != "", "lock package has no name")
        require(name not in by_name, "lock repeats a package name")
        by_name[name] = entry
    require(
        set(by_name) == {root_name, REGISTRY_NAME, git_name},
        "fixture lock package set changed",
    )
    root = by_name[root_name]
    require(root.get("version") == "0.1.0", "fixture root version changed")
    require(root.get("source") is None, "fixture root has an unexpected source")
    require(root.get("checksum") is None, "fixture root has an unexpected checksum")
    require(
        set(root.get("dependencies", [])) == {REGISTRY_NAME, git_name},
        "fixture root dependency set changed",
    )
    registry = by_name[REGISTRY_NAME]
    require(registry.get("version") == REGISTRY_VERSION, "registry version changed")
    require(
        registry.get("source") == inventory.REGISTRY_ORIGIN,
        "registry source changed",
    )
    require(
        registry.get("checksum") == REGISTRY_CHECKSUM,
        "registry checksum changed",
    )
    git = by_name[git_name]
    require(git.get("version") == "0.1.0", "Git package version changed")
    expected_source = (
        f"git+{git_url}?rev={GIT_FIXTURE_COMMIT}#{GIT_FIXTURE_COMMIT}"
    )
    require(git.get("source") == expected_source, "Git package source changed")
    require(git.get("checksum") is None, "Git package unexpectedly has a checksum")
    return {
        "format": format_version,
        "packages": sorted(by_name),
        "registry_checksum": REGISTRY_CHECKSUM,
        "git_source": expected_source,
        "git_commit": GIT_FIXTURE_COMMIT,
    }


def materialize_fixture(temp: Path) -> dict:
    fixture = temp / "fixture"
    fixture.mkdir(mode=0o700)
    (fixture / "src").mkdir(mode=0o700)
    (fixture / ".cargo").mkdir(mode=0o700)
    git_url = (fixture / "git-dep").as_uri()
    require(git_url.startswith("file://"), "the local Git URL is not a file URL")
    git_info = initialize_git_fixture(
        source=FIXTURE_DIR / "git-dep",
        destination=fixture / "git-dep",
        base=temp,
    )
    copy_pinned(
        FIXTURE_DIR / "src" / "main.rs",
        fixture / "src" / "main.rs",
        FIXTURE_FILES["src/main.rs"],
        "src/main.rs",
    )
    copy_pinned(
        FIXTURE_DIR / "cargo-config.toml",
        fixture / ".cargo" / "config.toml",
        FIXTURE_FILES["cargo-config.toml"],
        "cargo-config.toml",
    )
    manifest_info = render_manifest(
        FIXTURE_DIR / "Cargo.toml.in",
        git_url=git_url,
        destination=fixture / "Cargo.toml",
    )
    lock_text = render_lock(
        FIXTURE_DIR / "Cargo.lock.in",
        git_url=git_url,
        destination=fixture / "Cargo.lock",
    )
    lock_info = verify_lock_document(
        lock_text,
        git_url=git_url,
        root_name=manifest_info["root_name"],
        git_name=manifest_info["git_name"],
    )
    for relative in (
        "Cargo.toml",
        "Cargo.lock",
        "src/main.rs",
        ".cargo/config.toml",
        "git-dep/Cargo.toml",
        "git-dep/src/lib.rs",
    ):
        require((fixture / relative).is_file(), f"fixture file missing: {relative}")
    git_after_render = verify_git_repository(fixture / "git-dep", base=temp)
    require(git_after_render["commit"] == git_info["commit"], "Git commit changed")
    require(git_after_render["tree"] == git_info["tree"], "Git tree changed")
    return {
        "path": fixture,
        "git_url": git_url,
        "git": git_info,
        "manifest": manifest_info,
        "lock": lock_info,
        "rendered": {
            "Cargo.toml": sha256_file(fixture / "Cargo.toml"),
            "Cargo.lock": sha256_file(fixture / "Cargo.lock"),
            "src/main.rs": sha256_file(fixture / "src" / "main.rs"),
            ".cargo/config.toml": sha256_file(
                fixture / ".cargo" / "config.toml"
            ),
            "git-dep/Cargo.toml": sha256_file(
                fixture / "git-dep" / "Cargo.toml"
            ),
            "git-dep/src/lib.rs": sha256_file(
                fixture / "git-dep" / "src" / "lib.rs"
            ),
        },
    }


def snapshot_tree(root: Path) -> dict:
    root = root.absolute()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        info = os.fstat(fd)
        require(stat.S_ISDIR(info.st_mode), f"snapshot root is not a directory: {root.name}")
        document: dict = {
            "root": {
                "mode": stat.S_IMODE(info.st_mode),
                "uid": info.st_uid,
                "gid": info.st_gid,
                "dev": info.st_dev,
                "ino": info.st_ino,
            },
            "dirs": {},
            "files": {},
        }
        _snapshot_directory(fd, "", document)
        return document
    finally:
        os.close(fd)


def _snapshot_directory(fd: int, prefix: str, document: dict) -> None:
    for name in sorted(os.listdir(fd)):
        require(name not in (".", ".."), "unexpected directory entry")
        require("/" not in name, "unexpected slash in directory entry")
        relative = name if prefix == "" else f"{prefix}/{name}"
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            child = os.open(
                name,
                os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                dir_fd=fd,
            )
            try:
                child_info = os.fstat(child)
                require(
                    (child_info.st_dev, child_info.st_ino)
                    == (info.st_dev, info.st_ino),
                    f"directory changed during snapshot: {relative}",
                )
                document["dirs"][relative] = {
                    "mode": stat.S_IMODE(child_info.st_mode),
                    "uid": child_info.st_uid,
                    "gid": child_info.st_gid,
                    "dev": child_info.st_dev,
                    "ino": child_info.st_ino,
                }
                _snapshot_directory(child, relative, document)
            finally:
                os.close(child)
            continue
        require(
            stat.S_ISREG(info.st_mode),
            f"unsupported fixture entry: {relative}",
        )
        require(info.st_nlink == 1, f"linked fixture entry: {relative}")
        file_fd = os.open(
            name,
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
            dir_fd=fd,
        )
        try:
            opened = os.fstat(file_fd)
            require(
                stat.S_ISREG(opened.st_mode) and opened.st_nlink == 1,
                f"fixture entry changed kind: {relative}",
            )
            require(
                (opened.st_dev, opened.st_ino) == (info.st_dev, info.st_ino),
                f"fixture entry was replaced during snapshot: {relative}",
            )
            digest = None
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                digest = sha256_stream(handle)
            after = os.fstat(file_fd)
            require(
                after.st_size == opened.st_size
                and after.st_mtime_ns == opened.st_mtime_ns,
                f"fixture entry changed during snapshot: {relative}",
            )
            document["files"][relative] = {
                "sha256": digest,
                "size": opened.st_size,
                "mode": stat.S_IMODE(opened.st_mode),
                "uid": opened.st_uid,
                "gid": opened.st_gid,
                "nlink": opened.st_nlink,
                "dev": opened.st_dev,
                "ino": opened.st_ino,
            }
        finally:
            os.close(file_fd)


def freeze_tree(root: Path) -> None:
    document = snapshot_tree(root)
    for relative in sorted(document["files"]):
        os.chmod(root / relative, 0o444, follow_symlinks=False)
    for relative in sorted(document["dirs"], reverse=True):
        os.chmod(root / relative, 0o555, follow_symlinks=False)
    os.chmod(root, 0o555, follow_symlinks=False)


def thaw_tree(root: Path) -> None:
    if not root.exists():
        return
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in filenames:
            path = Path(dirpath) / name
            try:
                os.chmod(path, 0o600, follow_symlinks=False)
            except OSError:
                pass
        for name in dirnames:
            path = Path(dirpath) / name
            try:
                os.chmod(path, 0o700, follow_symlinks=False)
            except OSError:
                pass
    try:
        os.chmod(root, 0o700, follow_symlinks=False)
    except OSError:
        pass


def force_rmtree(root: Path) -> None:
    if not root.exists():
        return
    thaw_tree(root)
    shutil.rmtree(root, ignore_errors=True)


def require_snapshot_equal(before: dict, after: dict, label: str) -> None:
    if before == after:
        return
    before_files = set(before["files"])
    after_files = set(after["files"])
    changed = sorted(
        (before_files ^ after_files)
        | {
            relative
            for relative in before_files & after_files
            if before["files"][relative] != after["files"][relative]
        }
    )
    raise PreflightError(
        f"{label}: fixture source changed: {', '.join(changed[:5]) or 'metadata'}"
    )


def snapshot_summary(document: dict) -> dict:
    return {
        "files": len(document["files"]),
        "dirs": len(document["dirs"]),
        "bytes": sum(item["size"] for item in document["files"].values()),
        "sha256": hashlib.sha256(
            canonical_json(document).encode("utf-8")
        ).hexdigest(),
    }


def verify_empty_directory(path: Path, label: str) -> None:
    require(path.is_dir(), f"{label} is missing")
    require(not any(path.iterdir()), f"{label} is not empty")


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Let urllib fail the response, before it opens a new URL.


def download_pinned_file(
    *, url: str, expected_sha256: str, destination: Path, max_bytes: int, label: str
) -> dict:
    require(url in APPROVED_DOWNLOAD_URLS, f"{label} URL is not approved")
    require(
        not os.path.lexists(destination), f"pinned {label} destination already exists"
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(
        url, headers={"User-Agent": "alloto-dependency-trial/1"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    digest = hashlib.sha256()
    total = 0
    try:
        with opener.open(request, timeout=300) as response:
            require(response.status == 200, f"unexpected status downloading pinned {label}")
            with destination.open("xb") as handle:
                for chunk in iter(lambda: response.read(64 * 1024), b""):
                    total += len(chunk)
                    require(total <= max_bytes, f"pinned {label} exceeded its bound")
                    digest.update(chunk)
                    handle.write(chunk)
    except OSError as exc:
        raise PreflightError(f"could not download pinned {label}") from exc
    actual = digest.hexdigest()
    require(actual == expected_sha256, f"downloaded {label} does not match its reviewed hash")
    os.chmod(destination, 0o444)
    return {"label": label, "url": url, "sha256": actual, "bytes": total}


def download_pinned_crate(temp: Path) -> dict:
    require(
        CRATE_URL
        == (
            f"https://static.crates.io/crates/{REGISTRY_NAME}/"
            f"{REGISTRY_NAME}-{REGISTRY_VERSION}.crate"
        ),
        "the crate downloader URL is not the fixed reviewed origin",
    )
    destination = temp / "downloads" / f"{REGISTRY_NAME}-{REGISTRY_VERSION}.crate"
    info = download_pinned_file(
        url=CRATE_URL,
        expected_sha256=REGISTRY_CHECKSUM,
        destination=destination,
        max_bytes=MAX_CRATE_BYTES,
        label="crates.io fixture archive",
    )
    require(
        sha256_file(destination) == REGISTRY_CHECKSUM,
        "the downloaded crate archive does not match the reviewed checksum",
    )
    return {"path": destination, **info}


def write_vendor_checksum(directory: Path, *, package: str | None) -> None:
    files: dict[str, str] = {}
    reserved = ".cargo-checksum.json"
    for path in sorted(directory.rglob("*")):
        relative = path.relative_to(directory).as_posix()
        require(
            relative.casefold() != reserved,
            "vendor checksum file already exists",
        )
        require(
            not path.is_symlink(),
            f"vendor entry is a link: {path.name}",
        )
        if path.is_dir():
            continue
        require(
            path.is_file(),
            f"vendor entry is not a regular file: {path.name}",
        )
        files[relative] = sha256_file(path)
    document = {
        "$comment": VENDOR_COMMENT,
        "files": files,
        "package": package,
    }
    data = (
        json.dumps(document, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")
    checksum = directory / reserved
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(checksum, flags, 0o644)
    except FileExistsError as exc:
        raise PreflightError("vendor checksum file already exists") from exc
    except OSError as exc:
        raise PreflightError(
            "vendor checksum file could not be created exclusively"
        ) from exc
    try:
        os.fchmod(descriptor, 0o644)
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            require(written > 0, "vendor checksum write made no progress")
            view = view[written:]
    finally:
        os.close(descriptor)


def _validate_staged_vendor(
    directory: Path,
    *,
    files: dict[str, str],
    package: str | None,
) -> None:
    snapshot = snapshot_tree(directory)
    require(
        ".cargo-checksum.json" in snapshot["files"],
        "staged vendor checksum is missing",
    )
    actual = {
        relative: info["sha256"]
        for relative, info in snapshot["files"].items()
        if relative != ".cargo-checksum.json"
    }
    require(actual == files, "staged vendor file set changed")
    document = read_vendor_checksum(directory)
    require(
        document["package"] == package,
        "staged vendor package checksum changed",
    )
    require(
        document["files"] == files,
        "staged vendor checksum does not match its files",
    )


def _stage_crate_tree(
    snapshot: bytes,
    stage: Path,
    *,
    top: str,
    expected_source_sha256: str | None,
    expected_package_checksum: str,
) -> dict:
    files: dict[str, str] = {}
    directories: set[str] = set()
    folded: dict[str, str] = {}
    reserved = ".cargo-checksum.json"
    total_bytes = 0
    member_count = 0

    def record_path(relative: str) -> None:
        key = relative.casefold()
        previous = folded.get(key)
        require(
            previous is None or previous == relative,
            "crate archive has a case-insensitive path collision",
        )
        folded[key] = relative

    try:
        with gzip.GzipFile(
            fileobj=io.BytesIO(snapshot), mode="rb"
        ) as decoded:
            bounded = _BoundedDecodedStream(
                decoded,
                limit=MAX_CRATE_DECODED_BYTES,
                label="crate archive decoded stream",
            )
            with tarfile.open(fileobj=bounded, mode="r|") as bundle:
                for member in bundle:
                    member_count += 1
                    require(
                        member_count <= MAX_CRATE_MEMBERS,
                        "crate archive member count exceeded its budget",
                    )
                    name = PurePosixPath(member.name)
                    require(
                        not name.is_absolute()
                        and ".." not in name.parts
                        and "\x00" not in member.name,
                        "crate archive member has an unsafe path",
                    )
                    require(
                        not member.issym() and not member.islnk(),
                        "crate archive contains a link",
                    )
                    require(
                        member.isfile() or member.isdir(),
                        "crate archive contains a special file",
                    )
                    require(
                        member.name == top
                        or member.name.startswith(top + "/"),
                        "crate archive member is outside the reviewed top "
                        "directory",
                    )
                    relative = name.parts[1:]
                    if not relative:
                        require(
                            member.isdir(),
                            "crate archive top member is not a directory",
                        )
                        require(
                            member.size == 0,
                            "crate archive directory has unexpected data",
                        )
                        continue
                    relative_posix = "/".join(relative)
                    record_path(relative_posix)
                    require(
                        relative[0].casefold() != reserved,
                        "crate archive contains a vendor checksum entry",
                    )
                    target = stage.joinpath(*relative)
                    if member.isdir():
                        require(
                            member.size == 0,
                            "crate archive directory has unexpected data",
                        )
                        require(
                            relative_posix not in files,
                            "crate archive repeats a path",
                        )
                        directories.add(relative_posix)
                        target.mkdir(mode=0o755, parents=True, exist_ok=True)
                        continue
                    require(
                        relative_posix not in files
                        and relative_posix not in directories,
                        "crate archive repeats a path",
                    )
                    require(
                        member.size <= MAX_CRATE_MEMBER_BYTES,
                        "crate archive member exceeds its byte bound",
                    )
                    require(
                        total_bytes + member.size
                        <= MAX_CRATE_EXTRACTED_BYTES,
                        "crate archive exceeds its cumulative byte bound",
                    )
                    target.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
                    descriptor = os.open(
                        target,
                        os.O_WRONLY
                        | os.O_CREAT
                        | os.O_EXCL
                        | os.O_NOFOLLOW,
                        0o644,
                    )
                    digest = hashlib.sha256()
                    remaining = member.size
                    try:
                        source = bundle.extractfile(member)
                        require(
                            source is not None,
                            "crate archive file is unreadable",
                        )
                        while remaining > 0:
                            chunk = source.read(
                                min(CRATE_READ_CHUNK, remaining)
                            )
                            require(
                                bool(chunk),
                                "crate archive member is truncated",
                            )
                            remaining -= len(chunk)
                            total_bytes += len(chunk)
                            require(
                                total_bytes <= MAX_CRATE_EXTRACTED_BYTES,
                                "crate archive exceeds its cumulative "
                                "byte bound",
                            )
                            digest.update(chunk)
                            view = memoryview(chunk)
                            while view:
                                written = os.write(descriptor, view)
                                require(
                                    written > 0,
                                    "crate archive write made no progress",
                                )
                                view = view[written:]
                    finally:
                        os.close(descriptor)
                    files[relative_posix] = digest.hexdigest()
    except (OSError, tarfile.TarError, EOFError, zlib.error) as exc:
        raise PreflightError(
            f"could not extract the verified crate archive: "
            f"{type(exc).__name__}"
        ) from exc
    require(bool(files), "crate archive contains no files")
    if expected_source_sha256 is not None:
        require(
            "src/lib.rs" in files,
            "crate archive is missing its library source",
        )
        require(
            files["src/lib.rs"] == expected_source_sha256,
            "crate archive library source is not the reviewed source",
        )
    write_vendor_checksum(stage, package=expected_package_checksum)
    _validate_staged_vendor(
        stage, files=files, package=expected_package_checksum
    )
    return {
        "top": top,
        "file_count": len(files),
        "source_sha256": files.get("src/lib.rs"),
        "package": expected_package_checksum,
        "files": files,
    }


def extract_crate_vendor(
    crate: Path | bytes,
    destination: Path,
    *,
    expected_source_sha256: str | None = REGISTRY_SOURCE_SHA256,
    expected_package_checksum: str = REGISTRY_CHECKSUM,
    package_name: str = REGISTRY_NAME,
    package_version: str = REGISTRY_VERSION,
) -> dict:
    require(
        isinstance(package_name, str)
        and package_name
        and "/" not in package_name
        and "\\" not in package_name
        and package_name not in (".", ".."),
        "crate vendor package name is unsafe",
    )
    require(
        isinstance(package_version, str)
        and package_version
        and "/" not in package_version
        and "\\" not in package_version
        and package_version not in (".", ".."),
        "crate vendor package version is unsafe",
    )
    if isinstance(crate, (bytes, bytearray)):
        snapshot = bytes(crate)
        require(
            0 < len(snapshot) <= MAX_RETAINED_ARCHIVE_BYTES,
            "crate archive exceeds its byte bound",
        )
    elif isinstance(crate, (str, os.PathLike)):
        snapshot = _read_archive_snapshot(
            Path(crate), label="crate archive"
        )
    else:
        raise PreflightError(
            "crate archive is neither a path nor a verified snapshot"
        )
    require(
        isinstance(destination, Path),
        "crate vendor destination is not a path",
    )
    destination_name = destination.name
    require(
        destination_name not in ("", ".", "..")
        and "/" not in destination_name
        and "\x00" not in destination_name,
        "crate vendor destination is unsafe",
    )
    top = f"{package_name}-{package_version}"
    root = _open_private_root(
        destination.parent, label="crate vendor root"
    )
    stage_name = None
    published = False
    try:
        require(
            not _entry_exists(root, destination_name),
            "crate vendor destination already exists",
        )
        stage_name = _create_stage_directory(root, "crate-vendor")
        stage = root["path"] / stage_name
        info = _stage_crate_tree(
            snapshot,
            stage,
            top=top,
            expected_source_sha256=expected_source_sha256,
            expected_package_checksum=expected_package_checksum,
        )
        os.chmod(stage, 0o755)
        _publish_staged_directory(
            root,
            stage_name,
            destination_name,
            label=f"crate vendor destination {destination_name}",
        )
        published = True
        return info
    finally:
        if not published and stage_name is not None:
            _discard_stage(root, stage_name)
        _close_private_root(root)


def vendor_git_package(git_repo: Path, destination: Path) -> dict:
    require(
        isinstance(destination, Path),
        "Git vendor destination is not a path",
    )
    destination_name = destination.name
    require(
        destination_name not in ("", ".", "..")
        and "/" not in destination_name
        and "\x00" not in destination_name,
        "Git vendor destination is unsafe",
    )
    root = _open_private_root(
        destination.parent, label="Git vendor root"
    )
    stage_name = None
    published = False
    try:
        require(
            not _entry_exists(root, destination_name),
            "Git vendor destination already exists",
        )
        stage_name = _create_stage_directory(root, "git-vendor")
        stage = root["path"] / stage_name
        (stage / "src").mkdir(mode=0o755)
        copy_pinned(
            git_repo / "Cargo.toml",
            stage / "Cargo.toml",
            FIXTURE_FILES["git-dep/Cargo.toml"],
            "vendor Git Cargo.toml",
        )
        copy_pinned(
            git_repo / "src" / "lib.rs",
            stage / "src" / "lib.rs",
            FIXTURE_FILES["git-dep/src/lib.rs"],
            "vendor Git lib.rs",
        )
        write_vendor_checksum(stage, package=None)
        files = {
            "Cargo.toml": FIXTURE_FILES["git-dep/Cargo.toml"],
            "src/lib.rs": FIXTURE_FILES["git-dep/src/lib.rs"],
        }
        _validate_staged_vendor(stage, files=files, package=None)
        os.chmod(stage, 0o755)
        _publish_staged_directory(
            root,
            stage_name,
            destination_name,
            label=f"Git vendor destination {destination_name}",
        )
        published = True
        return {
            "package": None,
            "files": files,
        }
    finally:
        if not published and stage_name is not None:
            _discard_stage(root, stage_name)
        _close_private_root(root)


def reviewed_registry_pins() -> dict[tuple[str, str], dict]:
    """Return the exact #42 registry identities and archive checksums."""
    ledger = inventory.derive_reviewed_ledger()
    require(
        ledger["lock_sha256"] == REVIEWED_LOCK_SHA256,
        "#42 baseline lock hash changed",
    )
    require(
        ledger["ledger_sha256"] == REVIEWED_LEDGER_SHA256,
        "#42 baseline ledger hash changed",
    )
    pins: dict[tuple[str, str], dict] = {}
    for entry in ledger["packages"]:
        if entry.get("kind") != "registry":
            continue
        name = entry.get("name")
        version = entry.get("version")
        checksum = entry.get("checksum")
        require(
            entry.get("source") == inventory.REGISTRY_ORIGIN,
            "reviewed registry package has a different origin",
        )
        require(
            isinstance(name, str)
            and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name) is not None,
            "reviewed registry package name is unsafe",
        )
        require(
            isinstance(version, str)
            and re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version) is not None,
            "reviewed registry package version is unsafe",
        )
        require(
            isinstance(checksum, str)
            and re.fullmatch(r"[0-9a-f]{64}", checksum) is not None,
            "reviewed registry package has no pinned SHA-256",
        )
        key = (name, version)
        require(key not in pins, "reviewed registry identity is repeated")
        pins[key] = {
            "name": name,
            "version": version,
            "checksum": checksum,
        }
    require(
        len(pins) == inventory.REVIEWED_COUNTS["registry"],
        "reviewed registry pin count is not the #42 registry count",
    )
    return pins


def verify_retained_binding(retained_root: Path, binding: dict) -> dict:
    """Re-check the exact private directory the #75 sink bound before intake."""
    require(isinstance(binding, dict), "retained registry binding is missing")
    require(
        set(binding) == {"dev", "ino", "uid", "mode"},
        "retained registry binding fields changed",
    )
    try:
        info = os.lstat(retained_root)
    except OSError as exc:
        raise PreflightError("retained registry root is missing or unsafe") from exc
    require(
        stat.S_ISDIR(info.st_mode) and not stat.S_ISLNK(info.st_mode),
        "retained registry root is not a directory",
    )
    require(
        info.st_uid == os.geteuid(),
        "retained registry root has an unexpected owner",
    )
    require(
        info.st_mode & 0o077 == 0,
        "retained registry root is not private",
    )
    for key in ("dev", "ino", "uid"):
        require(
            isinstance(binding[key], int) and binding[key] == getattr(info, f"st_{key}"),
            f"retained registry binding changed: {key}",
        )
    require(
        isinstance(binding["mode"], int)
        and stat.S_IMODE(info.st_mode) == binding["mode"],
        "retained registry binding mode changed",
    )
    return {
        "dev": info.st_dev,
        "ino": info.st_ino,
        "uid": info.st_uid,
        "mode": stat.S_IMODE(info.st_mode),
    }


def verify_retained_archive(
    retained_root: Path,
    *,
    name: str,
    version: str,
    sha256: str,
    size: int,
) -> dict:
    """Return one bounded, authenticated #75 archive byte snapshot.

    The descriptor is opened without following links, every retained metadata
    check is repeated, and exactly the recorded length is read into memory.
    The same snapshot bytes are hashed here and later decompressed by
    ``extract_crate_vendor``; the retained pathname is never reopened.
    """
    require(
        isinstance(size, int)
        and not isinstance(size, bool)
        and 0 < size <= MAX_RETAINED_ARCHIVE_BYTES,
        "retained registry archive byte bound is invalid",
    )
    filename = f"{name}-{version}.crate"
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    descriptor = -1
    try:
        descriptor = os.open(retained_root / filename, flags)
        info = os.fstat(descriptor)
        require(
            stat.S_ISREG(info.st_mode),
            f"retained registry archive is not a regular file: {filename}",
        )
        require(
            info.st_uid == os.geteuid(),
            f"retained registry archive has an unexpected owner: {filename}",
        )
        require(
            stat.S_IMODE(info.st_mode) == 0o600,
            f"retained registry archive mode changed: {filename}",
        )
        require(
            info.st_size == size,
            f"retained registry archive length changed: {filename}",
        )
        digest = hashlib.sha256()
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(
                descriptor,
                min(1024 * 1024, size - total + 1),
            )
            if chunk == b"":
                break
            total += len(chunk)
            require(
                total <= size,
                f"retained registry archive exceeded its record length: {filename}",
            )
            digest.update(chunk)
            chunks.append(chunk)
        actual = digest.hexdigest()
        require(
            total == size,
            f"retained registry archive length changed: {filename}",
        )
        require(
            actual == sha256,
            f"retained registry archive checksum changed: {filename}",
        )
        snapshot = b"".join(chunks)
        require(
            len(snapshot) == total,
            f"retained registry archive snapshot changed: {filename}",
        )
    except OSError as exc:
        raise PreflightError(
            f"retained registry archive is missing or unsafe: {filename}"
        ) from exc
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    return {
        "name": name,
        "version": version,
        "sha256": actual,
        "bytes": total,
        "snapshot": snapshot,
    }


def vendor_retained_registry_archives(
    retained_root: Path,
    *,
    binding: dict,
    records: tuple[dict, ...] | list[dict],
    destination: Path,
) -> dict:
    """Vendor the exact #75-retained registry archives into a directory source.

    This consumes only bytes already verified and retained by the #75 sink in
    the same trusted job.  It re-checks the sink binding, requires the complete
    reviewed #42 registry plan with no extra, missing, repeated or unverified
    record, and hashes each retained archive into a bounded byte snapshot.
    The exact snapshot bytes are then decompressed, so the retained pathname is
    never reopened.  Every package is staged privately inside the trusted root,
    the complete staged tree is validated, and only then are the package
    entries published to non-existing destination names with an exclusive,
    non-replacing rename.  A failure before or during publication leaves no
    partial successful vendor tree.
    """
    verify_retained_binding(retained_root, binding)
    pins = reviewed_registry_pins()
    require(
        isinstance(records, (list, tuple)) and records,
        "retained registry records are empty",
    )
    retained: dict[tuple[str, str], dict] = {}
    total = 0
    for record in records:
        require(isinstance(record, dict), "retained registry record is not an object")
        require(
            set(record) == {"name", "version", "sha256", "bytes"},
            "retained registry record fields changed",
        )
        name = record["name"]
        version = record["version"]
        key = (name, version)
        require(
            isinstance(name, str)
            and re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name) is not None,
            "retained registry record name is unsafe",
        )
        require(
            isinstance(version, str)
            and re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+-]*", version) is not None,
            "retained registry record version is unsafe",
        )
        require(
            key in pins,
            "retained registry record is not in the reviewed #42 plan",
        )
        require(key not in retained, "retained registry record is repeated")
        size = record["bytes"]
        require(
            isinstance(size, int)
            and not isinstance(size, bool)
            and 0 < size <= MAX_RETAINED_ARCHIVE_BYTES,
            "retained registry record exceeds its byte bound",
        )
        total += size
        require(
            total <= MAX_RETAINED_TOTAL_BYTES,
            "retained registry records exceed the total byte bound",
        )
        require(
            record["sha256"] == pins[key]["checksum"],
            "retained registry record checksum changed from the reviewed #42 pin",
        )
        retained[key] = record
    require(
        set(retained) == set(pins),
        "retained registry plan is partial or has an unexpected identity",
    )
    require(
        isinstance(destination, Path),
        "retained registry vendor destination is not a path",
    )
    expected = sorted(f"{name}-{version}.crate" for name, version in pins)
    try:
        actual = sorted(os.listdir(retained_root))
    except OSError as exc:
        raise PreflightError("retained registry directory cannot be listed") from exc
    require(
        actual == expected,
        "retained registry directory is partial or has unexpected entries",
    )

    counts: dict[str, int] = {}
    for name, _version in pins:
        counts[name] = counts.get(name, 0) + 1
    entries_plan: dict[str, tuple[str, str]] = {}
    for name, version in sorted(pins):
        entry_name = name if counts[name] == 1 else f"{name}-{version}"
        entries_plan[entry_name] = (name, version)

    root = _open_private_root(
        destination, label="retained registry vendor root"
    )
    stage_name = None
    stage = None
    try:
        for entry_name in sorted(entries_plan):
            require(
                not _entry_exists(root, entry_name),
                f"retained registry vendor entry already exists: {entry_name}",
            )
        stage_name = _create_stage_directory(root, "retained-vendor")
        stage_root = root["path"] / stage_name
        entries: dict[str, dict] = {}
        files = 0
        for entry_name, (name, version) in sorted(entries_plan.items()):
            record = retained[(name, version)]
            archive = verify_retained_archive(
                retained_root,
                name=record["name"],
                version=record["version"],
                sha256=record["sha256"],
                size=record["bytes"],
            )
            info = extract_crate_vendor(
                archive["snapshot"],
                stage_root / entry_name,
                expected_source_sha256=None,
                expected_package_checksum=pins[(name, version)]["checksum"],
                package_name=name,
                package_version=version,
            )
            files += info["file_count"]
            entries[entry_name] = {
                "name": name,
                "version": version,
                "package": info["package"],
                "file_count": info["file_count"],
            }
        verify_retained_binding(retained_root, binding)

        stage = _open_private_root(
            stage_root, label="retained registry staging root"
        )
        require(
            sorted(os.listdir(stage["fd"])) == sorted(entries_plan),
            "retained registry staging tree is partial",
        )
        for entry_name, (name, version) in sorted(entries_plan.items()):
            info = os.stat(
                entry_name,
                dir_fd=stage["fd"],
                follow_symlinks=False,
            )
            require(
                stat.S_ISDIR(info.st_mode),
                f"retained registry staging entry is not a directory: "
                f"{entry_name}",
            )
            require(
                info.st_uid == os.geteuid(),
                f"retained registry staging entry has an unexpected owner: "
                f"{entry_name}",
            )
            require(
                stat.S_IMODE(info.st_mode) == 0o755,
                f"retained registry staging entry mode changed: {entry_name}",
            )
            checksum = read_vendor_checksum(stage_root / entry_name)
            require(
                checksum["package"] == pins[(name, version)]["checksum"],
                f"retained registry package checksum changed: {entry_name}",
            )
        for entry_name in sorted(entries_plan):
            require(
                not _entry_exists(root, entry_name),
                f"retained registry vendor entry already exists: {entry_name}",
            )
        _verify_private_root(root)
        published_entries: list[str] = []
        try:
            for entry_name in sorted(entries_plan):
                rename_exclusive(
                    stage["fd"],
                    entry_name,
                    root["fd"],
                    entry_name,
                    label=f"retained registry vendor entry {entry_name}",
                )
                published_entries.append(entry_name)
            _verify_private_root(root)
            require(
                sorted(os.listdir(stage["fd"])) == [],
                "retained registry staging tree is not empty",
            )
            os.rmdir(stage_name, dir_fd=root["fd"])
            stage_name = None
        except BaseException:
            for entry_name in reversed(published_entries):
                try:
                    rename_exclusive(
                        root["fd"],
                        entry_name,
                        stage["fd"],
                        entry_name,
                        label=(
                            "retained registry vendor rollback "
                            f"{entry_name}"
                        ),
                    )
                except BaseException:
                    try:
                        force_rmtree(root["path"] / entry_name)
                    except BaseException:
                        pass
            raise
        return {
            "packages": len(pins),
            "files": files,
            "bytes": total,
            "entries": entries,
        }
    finally:
        if stage is not None:
            _close_private_root(stage)
        if stage_name is not None:
            _discard_stage(root, stage_name)
        _close_private_root(root)


def read_vendor_checksum(directory: Path) -> dict:
    path = directory / ".cargo-checksum.json"
    require(path.is_file() and not path.is_symlink(), "vendor checksum is missing")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise PreflightError("vendor checksum is not valid JSON") from exc
    require(
        set(document) == {"$comment", "files", "package"},
        "vendor checksum fields changed",
    )
    require(
        isinstance(document["files"], dict) and document["files"],
        "vendor checksum has no files",
    )
    for relative, digest in document["files"].items():
        require(
            isinstance(relative, str)
            and relative != ""
            and not relative.startswith("/")
            and ".." not in PurePosixPath(relative).parts,
            "vendor checksum has an unsafe path",
        )
        require(
            isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest),
            "vendor checksum has an invalid digest",
        )
    require(
        document["package"] is None
        or (
            isinstance(document["package"], str)
            and re.fullmatch(r"[0-9a-f]{64}", document["package"])
        ),
        "vendor package checksum is invalid",
    )
    return document


def verify_vendor(vendor: Path, *, git_name: str) -> dict:
    require(vendor.is_dir(), "the reconstructed vendor source is missing")
    entries = sorted(path.name for path in vendor.iterdir())
    require(
        entries == sorted([REGISTRY_NAME, git_name]),
        "vendor source package set changed",
    )
    cfg_dir = vendor / REGISTRY_NAME
    git_dir = vendor / git_name
    for directory in (cfg_dir, git_dir):
        require(directory.is_dir(), "vendor package is not a directory")
        require(not directory.is_symlink(), "vendor package is a link")
    cfg_checksum = read_vendor_checksum(cfg_dir)
    require(
        cfg_checksum["package"] == REGISTRY_CHECKSUM,
        "vendor crate package checksum changed",
    )
    require(
        cfg_checksum["files"].get("src/lib.rs") == REGISTRY_SOURCE_SHA256,
        "vendor crate source hash changed",
    )
    git_checksum = read_vendor_checksum(git_dir)
    require(git_checksum["package"] is None, "vendor Git package has a checksum")
    require(
        git_checksum["files"]
        == {
            "Cargo.toml": FIXTURE_FILES["git-dep/Cargo.toml"],
            "src/lib.rs": FIXTURE_FILES["git-dep/src/lib.rs"],
        },
        "vendor Git file set changed",
    )
    for directory, checksum in ((cfg_dir, cfg_checksum), (git_dir, git_checksum)):
        snapshot = snapshot_tree(directory)
        actual = {
            relative: info["sha256"]
            for relative, info in snapshot["files"].items()
            if relative != ".cargo-checksum.json"
        }
        require(
            actual == checksum["files"],
            f"vendor package bytes changed: {directory.name}",
        )
    files = [path for path in vendor.rglob("*") if path.is_file()]
    return {
        "packages": entries,
        "file_count": len(files),
        "bytes": sum(path.stat().st_size for path in files),
        "cfg_if_package_sha256": cfg_checksum["package"],
        "cfg_if_source_sha256": cfg_checksum["files"]["src/lib.rs"],
        "git_package_sha256": None,
        "git_files": dict(sorted(git_checksum["files"].items())),
    }


def build_config_text(*, vendor: Path, git_url: str, git_commit: str) -> str:
    return (
        "[source.crates-io]\n"
        'replace-with = "vendored-sources"\n\n'
        f'[source."git+{git_url}?rev={git_commit}"]\n'
        f'git = "{git_url}"\n'
        f'rev = "{git_commit}"\n'
        'replace-with = "vendored-sources"\n\n'
        "[source.vendored-sources]\n"
        f'directory = "{vendor}"\n'
    )


def write_build_home(build_home: Path, config_text: str) -> dict:
    require(not build_home.exists(), "build home already exists")
    build_home.mkdir(mode=0o700)
    config = build_home / "config.toml"
    config.write_text(config_text, encoding="utf-8")
    os.chmod(config, 0o444)
    freeze_tree(build_home)
    snapshot = snapshot_tree(build_home)
    return {
        "config_sha256": sha256_file(config),
        "snapshot": snapshot,
        "summary": snapshot_summary(snapshot),
    }


def assert_no_ambient_cargo_config(*, fixture: Path, home: Path) -> dict:
    checked: list[str] = []
    for parent in fixture.parents:
        for name in ("config.toml", "config"):
            candidate = parent / ".cargo" / name
            checked.append(str(candidate))
            require(
                not os.path.lexists(candidate),
                f"ancestor Cargo config present: {candidate}",
            )
    for name in ("config.toml", "config"):
        candidate = home / ".cargo" / name
        checked.append(str(candidate))
        require(
            not os.path.lexists(candidate),
            f"home Cargo config present: {candidate}",
        )
    source_config = fixture / ".cargo" / "config.toml"
    require(
        source_config.is_file() and not source_config.is_symlink(),
        "the reviewed source Cargo config is missing",
    )
    require(
        sha256_file(source_config) == FIXTURE_FILES["cargo-config.toml"],
        "the reviewed source Cargo config changed",
    )
    return {
        "checked": checked,
        "source_config_sha256": FIXTURE_FILES["cargo-config.toml"],
    }


def assert_no_ancestor_cargo_config(
    *,
    fixture: Path,
    home: Path,
    build_home: Path,
    vendor: Path,
) -> dict:
    ambient = assert_no_ambient_cargo_config(fixture=fixture, home=home)
    build_config = build_home / "config.toml"
    require(
        sorted(path.name for path in build_home.iterdir()) == ["config.toml"],
        "build home has unexpected entries",
    )
    require(
        build_config.is_file() and not build_config.is_symlink(),
        "the sanitized build config is missing",
    )
    require(
        not list(vendor.rglob(".cargo/config*")),
        "a vendor package contains an unexpected Cargo config",
    )
    return {
        **ambient,
        "build_config_sha256": sha256_file(build_config),
        "build_config_only": True,
        "vendor_configs_absent": True,
    }


def negative_failure_identifies_cfg_if(
    returncode: int, stderr: str, *, fixture: Path, vendor: Path
) -> bool:
    # Cargo omits the version; the frozen manifest and lock pin it exactly.
    return returncode == 101 and stderr == (
        f"error: no matching package named `{REGISTRY_NAME}` found\n"
        f"location searched: directory source `{vendor}` "
        "(which is replacing registry `crates-io`)\n"
        f"required by package `alloto-preflight-fixture v0.1.0 ({fixture})`\n"
        "note: offline mode (via `--offline`) can sometimes cause surprising "
        "resolution failures\n"
        "help: if this error is too confusing you may wish to retry without `--offline`\n"
    )


def verify_toolchain_tree(metadata: dict, toolchain_path: Path) -> dict:
    installed = toolchain.verify_installed_tree(
        toolchain_path,
        expected_files=metadata["expected_files"],
        required_components=toolchain.REQUIRED_COMPONENTS,
    )
    require(
        installed["tree_sha256"] == metadata["expected_tree_sha256"],
        "installed toolchain tree does not match the verified archive",
    )
    return installed


def install_toolchain(temp: Path) -> dict:
    downloads = temp / "downloads"
    channel = downloads / f"channel-rust-{toolchain.RUST_VERSION}.toml"
    channel_info = download_pinned_file(
        url=toolchain.RUST_CHANNEL_URL,
        expected_sha256=toolchain.RUST_CHANNEL_SHA256,
        destination=channel,
        max_bytes=MAX_CHANNEL_BYTES,
        label="Rust channel manifest",
    )
    channel_text = toolchain.read_bounded(channel, max_bytes=MAX_CHANNEL_BYTES)
    channel_metadata = toolchain.verify_channel_metadata(channel_text)
    archive = downloads / (
        f"rust-{toolchain.RUST_VERSION}-{toolchain.HOST_TRIPLE}.tar.xz"
    )
    archive_info = download_pinned_file(
        url=toolchain.RUST_ARCHIVE_URL,
        expected_sha256=toolchain.RUST_ARCHIVE_SHA256,
        destination=archive,
        max_bytes=MAX_ARCHIVE_BYTES,
        label="Rust distribution archive",
    )
    metadata = toolchain.archive_metadata(archive)
    extract_root = temp / "dist"
    toolchain.extract_selected(archive, destination=extract_root, metadata=metadata)
    source_dir = extract_root / metadata["top"]
    installer = source_dir / "install.sh"
    require(installer.is_file(), "the official Rust installer is missing")
    toolchain_path = temp / "toolchain"
    install_env = toolchain.clean_environment(temp)
    install_result = toolchain.run_checked(
        [
            "/bin/bash",
            installer,
            f"--prefix={toolchain_path}",
            f"--components={','.join(toolchain.REQUIRED_COMPONENTS)}",
            "--disable-ldconfig",
        ],
        cwd=source_dir,
        env=install_env,
        timeout=INSTALL_TIMEOUT,
        label="official Rust installer",
        max_output=MAX_INSTALL_OUTPUT,
    )
    installed = verify_toolchain_tree(metadata, toolchain_path)
    rustc = toolchain_path / "bin" / "rustc"
    cargo = toolchain_path / "bin" / "cargo"
    require(rustc.is_file() and cargo.is_file(), "the pinned toolchain binaries are missing")
    version_env = toolchain.clean_environment(temp)
    version_env["PATH"] = f"{toolchain_path / 'bin'}:{TRUSTED_PATH}"
    rustc_result = toolchain.run_checked(
        [rustc, "-vV"],
        cwd=temp,
        env=version_env,
        timeout=60,
        label="rustc version probe",
        max_output=MAX_RUN_OUTPUT,
    )
    cargo_result = toolchain.run_checked(
        [cargo, "-V"],
        cwd=temp,
        env=version_env,
        timeout=60,
        label="cargo version probe",
        max_output=MAX_RUN_OUTPUT,
    )
    rustc_values: dict[str, str] = {}
    for line in rustc_result.stdout.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            rustc_values[key.strip()] = value.strip()
    require(
        rustc_values.get("release") == toolchain.RUST_VERSION,
        "rustc release is not the reviewed version",
    )
    require(
        rustc_values.get("commit-hash") == toolchain.RUSTC_COMMIT,
        "rustc commit is not the reviewed commit",
    )
    require(
        rustc_values.get("host") == toolchain.HOST_TRIPLE,
        "rustc host is not the reviewed host",
    )
    cargo_text = cargo_result.stdout.strip()
    require(
        cargo_text.startswith(f"cargo {toolchain.RUST_VERSION} "),
        "cargo release is not the reviewed version",
    )
    require(
        toolchain.CARGO_COMMIT[:9] in cargo_text,
        "cargo commit is not the reviewed commit",
    )
    return {
        "path": toolchain_path,
        "metadata": metadata,
        "channel": {**channel_info, **channel_metadata},
        "archive": archive_info,
        "installation": {
            "method": "official rust-*.tar.xz install.sh",
            "prefix": "private synthetic temp tree",
            "installer_exit": install_result.returncode,
            "installed_file_count": installed["file_count"],
            "installed_tree_sha256": installed["tree_sha256"],
            "installed_component_list": installed["component_list"],
            "installed_binary_sha256": installed["binary_sha256"],
        },
        "versions": {
            "rustc_release": rustc_values.get("release"),
            "rustc_commit": rustc_values.get("commit-hash"),
            "rustc_host": rustc_values.get("host"),
            "cargo": cargo_text,
            "cargo_probe_network_policy": "unsandboxed cargo -V; version only",
        },
    }


def sandbox_profile(
    *,
    scratch: Path,
    fixture: Path,
    protected: tuple[Path, ...],
    writable: tuple[Path, ...],
) -> str:
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny file-write*)",
    ]
    for path in protected:
        lines.append(f'(deny file-write* (subpath "{quote_profile_path(path)}"))')
    for path in writable:
        lines.append(f'(allow file-write* (subpath "{quote_profile_path(path)}"))')
    lines.extend(
        [
            '(allow file-write* (literal "/dev/null") (literal "/dev/urandom") '
            '(literal "/dev/random"))',
            '(deny file-read* (subpath "/Users"))',
            f'(allow file-read* (subpath "{quote_profile_path(scratch)}"))',
            # Match both config names on case-insensitive runner filesystems.
            '(deny file-read-data (regex #"/[.][Cc][Aa][Rr][Gg][Oo]/'
            '[Cc][Oo][Nn][Ff][Ii][Gg]([.][Tt][Oo][Mm][Ll])?$"))',
            '(allow file-read-data (literal '
            f'"{quote_profile_path(fixture / ".cargo" / "config.toml")}"))',
        ]
    )
    return "\n".join(lines) + "\n"


def write_profile(temp: Path, name: str, text: str) -> Path:
    path = temp / "profiles" / f"{name}.sb"
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o444)
    return path


def write_harness(temp: Path) -> Path:
    path = temp / "harness.py"
    path.write_text(HARNESS_SOURCE, encoding="utf-8")
    os.chmod(path, 0o444)
    return path


def run_sandboxed(
    profile: Path,
    argv: list[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    label: str,
    max_output: int,
) -> subprocess.CompletedProcess:
    require(SANDBOX_EXEC.is_file(), "the macOS sandbox launcher is missing")
    return toolchain.run_checked(
        [SANDBOX_EXEC, "-f", profile, *argv],
        cwd=cwd,
        env=env,
        timeout=timeout,
        label=label,
        max_output=max_output,
    )


def cargo_environment(temp: Path, toolchain_info: dict) -> dict[str, str]:
    env = toolchain.clean_environment(temp)
    env.update(
        {
            "PATH": f"{toolchain_info['path'] / 'bin'}:{TRUSTED_PATH}",
            "CARGO_TERM_COLOR": "never",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "RUST_BACKTRACE": "0",
        }
    )
    return env


def toolchain_info_path(env: dict[str, str]) -> Path:
    # The PATH prefix is the verified toolchain's bin directory.
    first = env["PATH"].split(":", 1)[0]
    cargo = Path(first) / "cargo"
    require(cargo.is_file(), "the verified cargo binary is missing")
    return cargo


def build_fixture(
    *,
    fixture: Path,
    build_home: Path,
    target: Path,
    profile: Path,
    env: dict[str, str],
    bin_name: str,
) -> dict:
    verify_empty_directory(target, "build target")
    build_env = dict(env)
    build_env.update(
        {
            "CARGO_HOME": str(build_home),
            "CARGO_TARGET_DIR": str(target),
            "CARGO_NET_OFFLINE": "true",
        }
    )
    result = run_sandboxed(
        profile,
        [str(toolchain_info_path(env)), "build", "--locked", "--offline"],
        cwd=fixture,
        env=build_env,
        timeout=BUILD_TIMEOUT,
        label="locked offline fixture build",
        max_output=MAX_BUILD_OUTPUT,
    )
    binary = target / "debug" / bin_name
    require(binary.is_file(), "the fixture binary is missing")
    require(not binary.is_symlink(), "the fixture binary is a link")
    binary_info = os.lstat(binary)
    require(stat.S_ISREG(binary_info.st_mode), "the fixture binary is not regular")
    require(binary_info.st_nlink == 1, "the fixture binary is hard-linked")
    run = run_sandboxed(
        profile,
        [binary],
        cwd=target,
        env=build_env,
        timeout=60,
        label="sandboxed fixture run",
        max_output=MAX_RUN_OUTPUT,
    )
    return {
        "exit": result.returncode,
        "output_bytes": len(result.stdout) + len(result.stderr),
        "output_sha256": sha256_text(result.stdout + result.stderr),
        "binary": {
            "name": bin_name,
            "sha256": sha256_file(binary),
            "bytes": binary_info.st_size,
        },
        "run_exit": run.returncode,
        "stdout": run.stdout.strip(),
        "stdout_sha256": sha256_text(run.stdout),
        "cargo_offline": True,
        "cargo_home": "sanitized read-only build config",
    }


def negative_control(
    *,
    temp: Path,
    fixture: Path,
    vendor: Path,
    git_name: str,
    git_url: str,
    git_commit: str,
    bin_name: str,
    env: dict[str, str],
) -> dict:
    negative_vendor = temp / "negative-vendor"
    require(not negative_vendor.exists(), "negative vendor already exists")
    negative_vendor.mkdir(mode=0o700)
    shutil.copytree(
        vendor / git_name,
        negative_vendor / git_name,
        symlinks=False,
    )
    freeze_tree(negative_vendor)
    negative_fixture = temp / "negative-fixture"
    shutil.copytree(fixture, negative_fixture, symlinks=False)
    freeze_tree(negative_fixture)
    before = snapshot_tree(negative_fixture)
    negative_build_home = temp / "negative-build-home"
    negative_config = build_config_text(
        vendor=negative_vendor,
        git_url=git_url,
        git_commit=git_commit,
    )
    write_build_home(negative_build_home, negative_config)
    negative_target = temp / "negative-target"
    negative_target.mkdir(mode=0o700)
    profile = write_profile(
        temp,
        "negative",
        sandbox_profile(
            scratch=temp,
            fixture=negative_fixture,
            protected=(
                negative_fixture,
                negative_vendor,
                negative_build_home,
            ),
            writable=(
                negative_target,
                temp / "home",
                temp / "tmp",
                temp / "logs",
            ),
        ),
    )
    negative_env = dict(env)
    negative_env.update(
        {
            "CARGO_HOME": str(negative_build_home),
            "CARGO_TARGET_DIR": str(negative_target),
            "CARGO_NET_OFFLINE": "true",
        }
    )
    require(SANDBOX_EXEC.is_file(), "the macOS sandbox launcher is missing")
    result = subprocess.run(
        [
            str(SANDBOX_EXEC),
            "-f",
            str(profile),
            str(toolchain_info_path(env)),
            "build",
            "--locked",
            "--offline",
        ],
        cwd=str(negative_fixture),
        env=negative_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=NEGATIVE_TIMEOUT,
    )
    combined = result.stdout + result.stderr
    require(
        len(combined) <= MAX_NEGATIVE_OUTPUT,
        "negative control output exceeded its bound",
    )
    after = snapshot_tree(negative_fixture)
    require_snapshot_equal(before, after, "negative control")
    binary = negative_target / "debug" / bin_name
    require(
        not binary.exists(),
        "the missing-cfg-if negative control produced a binary",
    )
    failed_as_expected = not result.stdout and negative_failure_identifies_cfg_if(
        result.returncode, result.stderr, fixture=negative_fixture, vendor=negative_vendor
    )
    require(
        failed_as_expected,
        "the negative control did not report missing cfg-if from the offline "
        "registry replacement",
    )
    return {
        "context": "same frozen fixture, lock, source config and Git input",
        "negative_vendor_packages": [git_name],
        "missing_dependency": REGISTRY_NAME,
        "missing_dependency_version": REGISTRY_VERSION,
        "cargo_offline": True,
        "exit": result.returncode,
        "failed_as_expected": failed_as_expected,
        "output_bytes": len(combined),
        "output_sha256": sha256_text(combined),
        "output_tail": combined[-500:].strip(),
        "source_unchanged": True,
        "build_home_only_config": True,
        "binary_absent": True,
    }


def extract_git_marker(fixture: Path) -> str:
    text = (fixture / "git-dep" / "src" / "lib.rs").read_text(encoding="utf-8")
    match = re.search(r'pub const MARKER: &str = "([^"]+)";', text)
    require(match is not None, "the reviewed Git marker is missing")
    return match.group(1)


def new_report() -> dict:
    return {
        "schema": 1,
        "kind": "d1-dependency-trial",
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
        "fixture": {},
        "toolchain": {},
        "freeze": {},
        "download": {},
        "vendor": {},
        "build_config": {},
        "config_audit": {},
        "config_audit_pre_network": {},
        "network_scope": {},
        "build": {},
        "network": {},
        "negative_control": {},
        "baseline": {},
        "checks": {},
        "limits": [
            "fixture closure only: one crates.io crate and one local Git package; "
            "the full 659-package Alloto closure is not attempted",
            "no candidate, #17, #31 or #36 execution, accounts, sudo, "
            "process-tree cleanup, cancellation, publish or deploy",
            "no client config, credentials, real user paths or application execution",
            "OS-offline Cargo evidence covers only dependency-resolving Cargo builds; "
            "cargo -V is an unsandboxed version probe",
            "the fixed-origin downloader rejects redirects and fetches only pinned "
            "toolchain/crate inputs; no OS per-host egress rule is claimed",
            "the trusted-download/vendor/offline boundary is proved for this "
            "fixture only; the full closure needs separate reviewed work",
        ],
    }


def write_report(report: dict) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        text = json.dumps(
            {
                "schema": 1,
                "kind": "d1-dependency-trial",
                "status": "failed",
                "reason": "report exceeded its reviewed bound",
            },
            sort_keys=True,
        ) + "\n"
    print(text, end="")


def finish(report: dict) -> None:
    report["finished_at"] = timestamp()
    write_report(report)


def run_trial(report: dict, provenance: dict) -> None:
    report["stage"] = "reuse"
    report["reuse"] = verify_module_pins()
    report["checks"]["reuse_pins"] = True

    report["stage"] = "baseline"
    ledger = inventory.derive_reviewed_ledger()
    require(
        ledger["lock_sha256"] == REVIEWED_LOCK_SHA256,
        "#42 baseline lock hash changed",
    )
    require(
        ledger["ledger_sha256"] == REVIEWED_LEDGER_SHA256,
        "#42 baseline ledger hash changed",
    )
    report["baseline"] = {
        "lock_sha256": ledger["lock_sha256"],
        "ledger_sha256": ledger["ledger_sha256"],
        "counts": ledger["counts"],
        "origins": ledger["origins"],
        "full_closure": {
            "status": "unproved",
            "reason": (
                "the fixture trial proves only its two-package download/vendor/"
                "offline boundary; the 659-package Alloto closure is separate work"
            ),
        },
    }
    report["checks"]["baseline_42"] = True

    report["stage"] = "temp"
    require(SANDBOX_EXEC.is_file(), "the macOS sandbox launcher is missing")
    require(GIT_BIN.is_file(), "the reviewed Git binary is missing")
    with toolchain.directory_fd(TEMP_PARENT, system_temp=True):
        temp = Path(
            tempfile.mkdtemp(prefix="alloto-dependency-trial-", dir=TEMP_PARENT)
        )
    try:
        layout = {}
        for name in (
            "home",
            "tmp",
            "downloads",
            "target",
            "logs",
            "profiles",
        ):
            path = temp / name
            path.mkdir(mode=0o700)
            layout[name] = verify_private_dir(path)
        (temp / "home" / ".cargo").mkdir(mode=0o700)
        temp_identity = verify_private_dir(temp)
        report["temp"] = {
            "parent": "validated Darwin system temp",
            "private": True,
            "dirs": sorted(layout),
            "identity": temp_identity,
        }

        report["stage"] = "fixture"
        source_hashes = verify_fixture_sources(FIXTURE_DIR)
        fixture_info = materialize_fixture(temp)
        fixture = fixture_info["path"]
        report["fixture"] = {
            "source_hashes": source_hashes,
            "git": fixture_info["git"],
            "manifest": fixture_info["manifest"],
            "lock": fixture_info["lock"],
            "rendered": fixture_info["rendered"],
        }
        report["checks"]["fixture_sources"] = True
        report["checks"]["fixture_git_pin"] = True
        report["checks"]["fixture_lock"] = True

        report["stage"] = "freeze"
        freeze_tree(fixture)
        before = snapshot_tree(fixture)
        for relative, expected in fixture_info["rendered"].items():
            require(
                relative in before["files"],
                f"frozen fixture file is missing: {relative}",
            )
            require(
                before["files"][relative]["sha256"] == expected,
                f"frozen fixture file changed: {relative}",
            )
        report["checks"]["frozen_pins"] = True
        report["freeze"] = {
            "source": snapshot_summary(before),
            "files": "0444",
            "directories": "0555",
            "enforcement": (
                "private 0700 scratch; snapshot includes content, mode, owner, "
                "inode and device; both Cargo build profiles deny network and "
                "writes to the source, vendor and build-config roots, leaving "
                "only the disposable target/home/tmp/logs writable"
            ),
        }
        report["checks"]["source_frozen"] = True

        report["config_audit_pre_network"] = assert_no_ambient_cargo_config(
            fixture=fixture,
            home=temp / "home",
        )
        report["checks"]["ambient_config_absent_before_network"] = True

        report["stage"] = "toolchain"
        toolchain_info = install_toolchain(temp)
        report["toolchain"] = {
            "reused_module": "d1_toolchain_preflight",
            "module_sha256": TOOLCHAIN_MODULE_SHA256,
            "channel": toolchain_info["channel"],
            "archive": toolchain_info["archive"],
            "installation": toolchain_info["installation"],
            "versions": toolchain_info["versions"],
        }
        report["checks"]["toolchain_installed"] = True
        report["checks"]["toolchain_versions"] = True

        metadata = toolchain_info["metadata"]
        toolchain_path = toolchain_info["path"]
        verify_toolchain_tree(metadata, toolchain_path)
        report["toolchain"]["tree_verified_before_network"] = True
        report["checks"]["toolchain_verified_before_network"] = True
        require_snapshot_equal(before, snapshot_tree(fixture), "after toolchain install")
        report["checks"]["source_unchanged_after_toolchain"] = True

        target = temp / "target"
        home = temp / "home"
        tmp = temp / "tmp"
        logs = temp / "logs"

        report["stage"] = "download"
        download_info = download_pinned_crate(temp)
        report["download"] = {
            "url": download_info["url"],
            "sha256": download_info["sha256"],
            "bytes": download_info["bytes"],
            "fixed_origin": True,
        }
        report["network_scope"] = {
            "http_redirects": "rejected before follow on toolchain and crate downloads",
            "fixed_downloads": [
                {
                    "purpose": "toolchain",
                    "pins": "#40 fixed URLs and SHA-256 values",
                },
                {
                    "purpose": "fixture crate",
                    "url": CRATE_URL,
                    "sha256": REGISTRY_CHECKSUM,
                },
            ],
            "os_per_host_egress_rule": "not claimed",
        }
        report["checks"]["crate_download"] = True
        require_snapshot_equal(
            before, snapshot_tree(fixture), "after crate download"
        )
        report["checks"]["source_unchanged_after_download"] = True

        report["stage"] = "vendor"
        vendor = temp / "vendor"
        vendor.mkdir(mode=0o700)
        git_name = fixture_info["manifest"]["git_name"]
        crate_vendor = extract_crate_vendor(
            download_info["path"], vendor / REGISTRY_NAME
        )
        git_vendor = vendor_git_package(
            fixture / "git-dep", vendor / git_name
        )
        build_config = build_config_text(
            vendor=vendor,
            git_url=fixture_info["manifest"]["git_url"],
            git_commit=GIT_FIXTURE_COMMIT,
        )
        build_home = temp / "build-home"
        build_home_info = write_build_home(build_home, build_config)
        freeze_tree(vendor)
        vendor_before = snapshot_tree(vendor)
        vendor_info = verify_vendor(vendor, git_name=git_name)
        build_home_before = build_home_info["snapshot"]
        config_audit = assert_no_ancestor_cargo_config(
            fixture=fixture,
            home=home,
            build_home=build_home,
            vendor=vendor,
        )
        report["vendor"] = {
            **vendor_info,
            "crate": crate_vendor,
            "git": git_vendor,
            "registry_index_build_visible": False,
            "source": "sanitized read-only directory source",
        }
        report["build_config"] = {
            "path": "sanitized private CARGO_HOME/config.toml",
            "sha256": build_home_info["config_sha256"],
            "source_replacements": [
                "crates-io",
                (
                    f"git+{fixture_info['manifest']['git_url']}"
                    f"?rev={GIT_FIXTURE_COMMIT}"
                ),
            ],
            "read_only": True,
            "registry_index_build_visible": False,
        }
        report["config_audit"] = config_audit
        report["checks"]["vendor_reconstructed"] = True
        report["checks"]["vendor_authenticated"] = True
        report["checks"]["build_config_authenticated"] = True
        report["checks"]["ancestor_config_absent"] = True

        build_profile = write_profile(
            temp,
            "build",
            sandbox_profile(
                scratch=temp,
                fixture=fixture,
                protected=(fixture, vendor, build_home),
                writable=(target, home, tmp, logs),
            ),
        )
        env = cargo_environment(temp, toolchain_info)

        report["stage"] = "prebuild"
        require_snapshot_equal(before, snapshot_tree(fixture), "before build")
        require_snapshot_equal(vendor_before, snapshot_tree(vendor), "before build")
        require_snapshot_equal(
            build_home_before, snapshot_tree(build_home), "before build"
        )
        verify_empty_directory(target, "build target")
        verify_toolchain_tree(metadata, toolchain_path)
        require(
            verify_private_dir(temp) == temp_identity,
            "scratch root changed before the build",
        )
        report["checks"]["toolchain_verified_before_build"] = True
        report["checks"]["vendor_verified_before_build"] = True
        report["checks"]["build_config_verified_before_build"] = True
        report["checks"]["source_unchanged_before_build"] = True

        report["stage"] = "network_control"
        harness = write_harness(temp)
        network_report: dict = {"checks": {}}
        toolchain.network_controls(
            temp=temp,
            profile=build_profile,
            harness=harness,
            report=network_report,
        )
        report["network"] = network_report.get("network", {})
        report["checks"].update(network_report.get("checks", {}))
        report["checks"]["network_denied"] = True
        report["checks"]["network_listener_live"] = True

        report["stage"] = "build"
        build_info = build_fixture(
            fixture=fixture,
            build_home=build_home,
            target=target,
            profile=build_profile,
            env=env,
            bin_name=fixture_info["manifest"]["bin_name"],
        )
        report["build"] = build_info
        require_snapshot_equal(before, snapshot_tree(fixture), "after offline build")
        require_snapshot_equal(
            vendor_before, snapshot_tree(vendor), "after offline build"
        )
        require_snapshot_equal(
            build_home_before, snapshot_tree(build_home), "after offline build"
        )
        require(
            verify_private_dir(temp) == temp_identity,
            "scratch root changed during the offline build",
        )
        expected_marker = f"fixture-ok {extract_git_marker(fixture)}"
        require(
            build_info["stdout"] == expected_marker,
            "the fixture marker is wrong",
        )
        report["checks"]["build_offline"] = True
        report["checks"]["source_unchanged_after_build"] = True
        report["checks"]["vendor_unchanged_after_build"] = True
        report["checks"]["build_config_unchanged_after_build"] = True
        report["checks"]["binary"] = True
        report["checks"]["run_marker"] = True

        report["stage"] = "negative"
        report["negative_control"] = negative_control(
            temp=temp,
            fixture=fixture,
            vendor=vendor,
            git_name=git_name,
            git_url=fixture_info["manifest"]["git_url"],
            git_commit=GIT_FIXTURE_COMMIT,
            bin_name=fixture_info["manifest"]["bin_name"],
            env=env,
        )
        report["checks"]["negative_missing_cfg_if"] = True
        report["checks"]["negative_failed"] = True
        report["checks"]["negative_source_unchanged"] = True
        report["checks"]["dependency_resolving_cargo_offline"] = True
        report["network_scope"]["dependency_resolving_cargo"] = {
            "invocations": ["build", "negative_control"],
            "command": "cargo build --locked --offline",
            "os_network_denied": True,
        }

        report["stage"] = "complete"
        report["status"] = "passed"
        report["reason"] = (
            "reviewed fixture frozen; the fixed-origin trusted downloader "
            "downloaded only the pinned crate archive; the sanitized read-only "
            "vendor source and build config were authenticated; both dependency-"
            "resolving Cargo builds ran --offline under OS network denial; the "
            "negative control reported missing cfg-if from the registry replacement"
        )
    finally:
        force_rmtree(temp)


def main(
    argv: list[str] | None = None,
    *,
    system: str | None = None,
    machine: str | None = None,
    euid: int | None = None,
    environ: dict[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Trusted fixture download/vendor/offline-boundary trial."
    )
    parser.add_argument("--_connect", type=int, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args._connect is not None:
        return connect_main(args._connect)

    system = platform_module.system() if system is None else system
    machine = platform_module.machine() if machine is None else machine
    euid = os.geteuid() if euid is None else euid
    environ = dict(os.environ) if environ is None else environ
    report = new_report()
    exit_code = EXIT_FAILED
    try:
        provenance = validate_launch(
            environ, system=system, machine=machine, euid=euid
        )
        report["provenance"] = provenance
        report["checks"]["launch"] = True
        run_trial(report, provenance)
        exit_code = EXIT_OK
    except (
        PreflightError,
        OSError,
        ValueError,
        subprocess.SubprocessError,
        inventory.LedgerRejected,
    ) as exc:
        report["status"] = "failed"
        report["reason"] = f"{type(exc).__name__}: {exc}"
        exit_code = EXIT_FAILED
    finally:
        finish(report)
    return exit_code


def connect_main(port: int) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(1.0)
        sock.connect(("127.0.0.1", port))
    except PermissionError as exc:
        print(f"denied:{exc.errno}")
        return 3
    except OSError as exc:
        print(f"error:{exc.errno}")
        return 4
    else:
        print("connected")
        return 0
    finally:
        sock.close()


if __name__ == "__main__":
    raise SystemExit(main())
