#!/usr/bin/env python3
"""Immutable crates.io registry intake for the reviewed 5c2d40d closure.

This is the next Round 4 A2 dependency-only slice.  It is *not* the D1
candidate gate and it does not build Alloto.  It reuses the pinned #42 ledger
after verifying its exact bytes and downloads only the 638 crates.io registry
archives named by that lock.  When the working lock is the reviewed successor,
the baseline is resolved only through the explicit #83 successor proof, which
reconstructs the same historical #42 ledger; any other lock still refuses.  The 18 Git-pinned packages, the three workspace
packages, the cold offline build, lifecycle, cancellation and cleanup remain
separate unproved work.

For every registry package the script:

* derives one lower-case ``https://static.crates.io/crates/...`` URL from the
  exact allowed ledger name, version and source; no URL, path, flag or
  environment override is accepted;
* requires the exact HTTPS origin, an empty query/fragment, no userinfo and no
  percent escapes, and refuses redirects before following them;
* uses only an empty proxy handler and the standard unauthenticated opener (no
  proxy, netrc, auth or cookie handler) with one fixed User-Agent header and a
  fixed TLS context that ignores trust-store/key-log environment overrides
  before context creation (certificate and hostname verification are required,
  TLS 1.2 is the floor, and there is no weaker fallback);
* hashes capped response chunks directly in memory, checks any declared
  Content-Length so silent short reads fail, bounds each archive and the total
  bytes, and verifies the pinned Cargo.lock SHA-256.  By default no archive is
  persisted and nothing is retained for a later build.  An internal,
  caller-supplied ``VerifiedArtifactSink`` may instead receive the exact
  verified bytes for a later same-job cold step; it is never reachable from the
  CLI, environment or workflow, writes one exclusive private
  ``<name>-<version>.crate`` record per reviewed artifact, and never extracts,
  emits or commits an archive.

The 60-second timeout is a per-socket-operation timeout, not a wall-clock
deadline; the hosted workflow's 45-minute job timeout bounds total runtime.
HTTP framing/truncation failures are reported as bounded JSON failures with
the current package identity and verified count, never as a traceback or a
stale running marker.

The CLI takes no arguments, only prints a bounded JSON report and refuses
unless it runs in the exact official ``workflow_dispatch`` context on the
GitHub-hosted ``macos-15`` runner with ``github-hosted``/``macOS``/``ARM64``
markers.  It never reads a candidate manifest, executes a shell, invokes
Cargo/Git or uses user configuration.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import platform as platform_module
import re
import ssl
import stat
import sys
import types
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent

EXIT_OK = 0
EXIT_FAILED = 1

REPOSITORY = "alloto-ai/alloto-desktop"
WORKFLOW_FILE = "d1-registry-intake.yml"
WORKFLOW_NAME = "d1-registry-intake"
CHECK_NAME = "registry-intake"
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

# The only download origin and the only URL shape this script will request.
REGISTRY_DOWNLOAD_ORIGIN = "https://static.crates.io"
REGISTRY_DOWNLOAD_PREFIX = f"{REGISTRY_DOWNLOAD_ORIGIN}/crates/"
USER_AGENT = "alloto-registry-intake/1"

# Byte bounds and socket-operation timeout.  The total budget is far above the
# expected closure size but keeps a hostile or accidental response from
# growing without limit.  REQUEST_TIMEOUT is passed to the socket as a per-read
# timeout; it is not a wall-clock deadline.  The workflow's 45-minute job
# timeout bounds the whole trial.
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_RETAINED_FILES = REVIEWED_COUNTS["registry"]
REQUEST_TIMEOUT = 60
MAX_REPORT_BYTES = 256 * 1024
MAX_FAILURE_MESSAGE = 1024

# Environment overrides that could redirect trust anchors or enable TLS key
# logging.  They are removed before the fixed TLS context is created and then
# restored; they never influence the context.
TLS_ENVIRONMENT_OVERRIDES = ("SSL_CERT_FILE", "SSL_CERT_DIR", "SSLKEYLOGFILE")

_NAME = re.compile(r"^[a-z][a-z0-9_-]{0,63}$")
_SEMVER_ID = r"[0-9A-Za-z-]+"
_VERSION = re.compile(
    r"^[0-9]+\.[0-9]+\.[0-9]+"
    r"(?:-" + _SEMVER_ID + r"(?:\." + _SEMVER_ID + r")*)?"
    r"(?:\+" + _SEMVER_ID + r"(?:\." + _SEMVER_ID + r")*)?$"
)
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


class PreflightError(RuntimeError):
    """A required prerequisite or proof failed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PreflightError(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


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
    return {
        "inventory_module_sha256": INVENTORY_MODULE_SHA256,
        "lock_sha256": REVIEWED_LOCK_SHA256,
        "ledger_sha256": REVIEWED_LEDGER_SHA256,
        "counts": dict(REVIEWED_COUNTS),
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
        == [{"url": inventory.GIT_ORIGIN_URL, "rev": inventory.GIT_ORIGIN_REV}],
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


SUCCESSOR_MODULE_PATH = HERE / "d1_workspace_successor_inputs.py"
_successor_module = None


def load_successor_module():
    """Load the fixed #83 successor proof on first use, never at import time."""
    global _successor_module
    if _successor_module is None:
        data = SUCCESSOR_MODULE_PATH.read_bytes()
        module = types.ModuleType("d1_workspace_successor_inputs")
        module.__file__ = str(SUCCESSOR_MODULE_PATH)
        module.__package__ = ""
        sys.modules["d1_workspace_successor_inputs"] = module
        exec(compile(data, str(SUCCESSOR_MODULE_PATH), "exec"), module.__dict__)
        _successor_module = module
    return _successor_module


def verify_reviewed_baseline() -> dict:
    """Require the reviewed baseline, or the explicit successor #83 proof."""
    try:
        ledger = inventory.derive_reviewed_ledger()
    except inventory.LedgerRejected:
        ledger = load_successor_module().verified_historical_ledger()
    return validate_baseline_ledger(ledger)


def require_approved_artifact_url(url: str) -> str:
    """Accept only the fixed lower-case HTTPS crates.io artifact origin."""
    require(
        isinstance(url, str) and url == url.lower(),
        "registry URL is not lower-case",
    )
    require(
        url.startswith(REGISTRY_DOWNLOAD_PREFIX),
        "registry URL is not the approved crates.io origin",
    )
    parsed = urllib.parse.urlsplit(url)
    require(parsed.scheme == "https", "registry URL is not HTTPS")
    require(
        parsed.netloc == "static.crates.io",
        "registry URL origin is not approved",
    )
    require(
        parsed.username is None and parsed.password is None,
        "registry URL has userinfo",
    )
    require(parsed.port is None, "registry URL has a non-default port")
    require(
        parsed.query == "" and parsed.fragment == "",
        "registry URL has query/fragment",
    )
    path = parsed.path
    require(path.startswith("/crates/"), "registry URL path is not approved")
    require(".." not in path.split("/"), "registry URL path traverses")
    require("%" not in path and "\\" not in path, "registry URL path is not canonical")
    return url


def artifact_url(entry: dict) -> str:
    """Derive the fixed crates.io URL exclusively from one ledger identity."""
    require(isinstance(entry, dict), "registry ledger entry is not an object")
    require(entry.get("kind") == "registry", "artifact is not a registry package")
    require(
        entry.get("source") == inventory.REGISTRY_ORIGIN,
        "artifact is not from the reviewed crates.io registry",
    )
    name = entry.get("name")
    version = entry.get("version")
    require(
        isinstance(name, str) and _NAME.fullmatch(name),
        "registry crate name is not allowed",
    )
    require(name == name.lower(), "registry crate name is not lower-case")
    require(
        isinstance(version, str) and _VERSION.fullmatch(version),
        "registry crate version is not allowed",
    )
    url = f"{REGISTRY_DOWNLOAD_ORIGIN}/crates/{name}/{name}-{version}.crate"
    require(url == url.lower(), "registry artifact URL is not lower-case")
    return require_approved_artifact_url(url)


def validate_artifact(artifact: dict) -> dict:
    """Re-derive and validate one planned artifact before any transport."""
    require(isinstance(artifact, dict), "registry artifact is not an object")
    expected_url = artifact_url(
        {
            "kind": "registry",
            "source": inventory.REGISTRY_ORIGIN,
            "name": artifact.get("name"),
            "version": artifact.get("version"),
        }
    )
    require(
        artifact.get("url") == expected_url,
        "registry artifact URL was not derived from its ledger identity",
    )
    checksum = artifact.get("checksum")
    require(
        isinstance(checksum, str) and _HEX64.fullmatch(checksum),
        "registry artifact has no pinned SHA-256",
    )
    return {
        "name": artifact["name"],
        "version": artifact["version"],
        "checksum": checksum,
        "url": expected_url,
    }


def plan_registry_artifacts(ledger: dict) -> list[dict]:
    """Return the exact 638 registry artifacts named by the reviewed ledger."""
    require(isinstance(ledger, dict), "ledger is not an object")
    packages = ledger.get("packages")
    require(isinstance(packages, list), "ledger packages are missing")
    artifacts: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for entry in packages:
        if not isinstance(entry, dict) or entry.get("kind") != "registry":
            continue
        url = artifact_url(entry)
        checksum = entry.get("checksum")
        require(
            isinstance(checksum, str) and _HEX64.fullmatch(checksum),
            "registry package has no pinned SHA-256",
        )
        key = (entry["name"], entry["version"])
        require(key not in seen, "registry artifact identity is repeated")
        seen.add(key)
        artifacts.append(
            {
                "name": entry["name"],
                "version": entry["version"],
                "checksum": checksum,
                "url": url,
            }
        )
    require(
        len(artifacts) == REVIEWED_COUNTS["registry"],
        "registry artifact count is not the reviewed 638",
    )
    artifacts.sort(key=lambda artifact: (artifact["name"], artifact["version"]))
    return artifacts


def plan_registry_artifacts_from_historical_ledger(ledger: dict) -> list[dict]:
    """Plan from the exact historical #42 ledger supplied by #83.

    The ledger must still pass the complete reviewed baseline validation.
    This seam only lets the successor proof hand over the already reconstructed
    historical body; it does not accept a successor lock, record delta or
    caller-selected baseline.
    """
    validate_baseline_ledger(ledger)
    return plan_registry_artifacts(ledger)


def artifacts_digest(artifacts: list[dict]) -> str:
    body = json.dumps(artifacts, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(body.encode("utf-8"))


def open_private_sink(root: Path) -> int:
    """Open an existing private, same-owner directory without following links."""
    require(
        hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW"),
        "platform cannot open a private artifact sink safely",
    )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        descriptor = os.open(root, flags)
    except OSError as exc:
        raise PreflightError(
            "artifact sink directory is not accessible without following links"
        ) from exc
    try:
        info = os.fstat(descriptor)
        require(stat.S_ISDIR(info.st_mode), "artifact sink is not a directory")
        require(
            info.st_uid == os.geteuid(),
            "artifact sink directory has an unexpected owner",
        )
        require(
            info.st_mode & 0o077 == 0,
            "artifact sink directory is not private",
        )
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


class VerifiedArtifactSink:
    """Exclusive private sink for bytes that already matched the #42 lock.

    The caller owns the directory and its ancestors and must hand over a
    private, stable location for the whole job.  Binding opens that directory
    once, checks it is empty and owned by the current account, and keeps the
    descriptor open through the last write.  Records are staged under a hidden
    temporary name and the exact ``<name>-<version>.crate`` basename is
    published only after the write, size, mode, digest and fsync checks pass;
    publication uses a hard link, so an existing name is refused rather than
    replaced.  A leftover private staging link does not undo the published
    record, but blocks handoff and further writes.  A closed or failed sink
    accepts no further bytes.  The sink is never reachable from the CLI,
    environment or workflow and does not extract, emit or commit an archive.
    A handoff must pass this bound sink (or its ``binding`` record), not a
    mutable path.
    """

    _STAGE_ATTEMPTS = 4

    def __init__(
        self,
        root: Path,
        *,
        max_files: int | None = None,
        max_total_bytes: int | None = None,
    ) -> None:
        self._root = Path(root)
        self._max_files = (
            MAX_RETAINED_FILES if max_files is None else max_files
        )
        self._max_total_bytes = (
            MAX_TOTAL_BYTES if max_total_bytes is None else max_total_bytes
        )
        require(
            isinstance(self._max_files, int) and self._max_files > 0,
            "artifact sink file bound is invalid",
        )
        require(
            isinstance(self._max_total_bytes, int)
            and self._max_total_bytes > 0,
            "artifact sink byte bound is invalid",
        )
        self._state = "new"
        self._descriptor = -1
        self._binding: dict | None = None
        self._bound: dict[tuple[str, str], dict] | None = None
        self._records: dict[tuple[str, str], dict] = {}
        self._bytes = 0
        self._cleanup_pending = False

    @property
    def count(self) -> int:
        return len(self._records)

    @property
    def bytes(self) -> int:
        return self._bytes

    @property
    def remaining_bytes(self) -> int:
        return self._max_total_bytes - self._bytes

    @property
    def cleanup_pending(self) -> bool:
        return self._cleanup_pending

    @property
    def is_open(self) -> bool:
        return self._state == "bound" and self._descriptor >= 0

    @property
    def binding(self) -> dict | None:
        if self._binding is None:
            return None
        return dict(self._binding)

    @property
    def records(self) -> tuple[dict, ...]:
        return tuple(dict(self._records[key]) for key in sorted(self._records))

    def _require_open(self) -> None:
        require(
            self._state == "bound" and self._descriptor >= 0,
            "artifact sink is not bound, closed or failed",
        )
        binding = self._binding
        require(binding is not None, "artifact sink binding is missing")
        info = os.fstat(self._descriptor)
        require(
            stat.S_ISDIR(info.st_mode),
            "artifact sink binding is not a directory",
        )
        require(
            info.st_dev == binding["dev"] and info.st_ino == binding["ino"],
            "artifact sink binding changed",
        )
        require(
            info.st_uid == os.geteuid(),
            "artifact sink binding owner changed",
        )
        require(
            info.st_mode & 0o077 == 0,
            "artifact sink binding is not private",
        )

    def _fail(self) -> None:
        self._state = "failed"
        descriptor, self._descriptor = self._descriptor, -1
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass

    def close(self) -> None:
        """Close the held directory descriptor; no later store can publish."""
        descriptor, self._descriptor = self._descriptor, -1
        if descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        if self._state != "failed":
            self._state = "closed"

    def bind(self, artifacts: list[dict]) -> None:
        """Bind once to the exact reviewed registry plan before any write."""
        require(
            self._state == "new",
            "artifact sink was bound more than once or is closed",
        )
        descriptor = -1
        try:
            require(
                isinstance(artifacts, list) and artifacts,
                "artifact sink plan is empty",
            )
            require(
                len(artifacts) <= self._max_files,
                "artifact sink plan exceeds its file bound",
            )
            planned: dict[tuple[str, str], dict] = {}
            for artifact in artifacts:
                checked = validate_artifact(artifact)
                key = (checked["name"], checked["version"])
                require(
                    key not in planned,
                    "artifact sink plan repeats an identity",
                )
                planned[key] = checked
            descriptor = open_private_sink(self._root)
            info = os.fstat(descriptor)
            try:
                entries = os.listdir(descriptor)
            except OSError as exc:
                raise PreflightError(
                    "artifact sink directory cannot be listed"
                ) from exc
            require(
                not entries,
                "artifact sink directory is not empty",
            )
        except BaseException:
            if descriptor >= 0:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
            self._state = "failed"
            raise
        self._descriptor = descriptor
        self._binding = {
            "dev": info.st_dev,
            "ino": info.st_ino,
            "uid": info.st_uid,
            "mode": stat.S_IMODE(info.st_mode),
        }
        self._bound = planned
        self._state = "bound"

    @staticmethod
    def _write_all(descriptor: int, data: bytes | bytearray) -> None:
        view = memoryview(data)
        while view:
            written = os.write(descriptor, view)
            require(written > 0, "artifact sink write made no progress")
            view = view[written:]

    @staticmethod
    def _staged_digest(descriptor: int, name: str) -> str:
        digest = hashlib.sha256()
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        record_descriptor = os.open(name, flags, dir_fd=descriptor)
        try:
            for chunk in iter(lambda: os.read(record_descriptor, 64 * 1024), b""):
                digest.update(chunk)
        finally:
            os.close(record_descriptor)
        return digest.hexdigest()

    def _create_stage(self, descriptor: int) -> tuple[str, int]:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        flags |= getattr(os, "O_CLOEXEC", 0)
        for _ in range(self._STAGE_ATTEMPTS):
            name = f".retain-{os.urandom(16).hex()}.tmp"
            try:
                record_descriptor = os.open(
                    name, flags, 0o600, dir_fd=descriptor
                )
            except FileExistsError:
                continue
            return name, record_descriptor
        raise PreflightError("artifact sink could not allocate a staging name")

    def store(self, artifact: dict, data: bytes | bytearray) -> dict:
        """Return the committed record; cleanup_pending still blocks handoff."""
        self._require_open()
        try:
            require(
                isinstance(data, (bytes, bytearray)),
                "artifact sink bytes are not a byte string",
            )
            length = len(data)
            require(
                0 < length <= MAX_ARCHIVE_BYTES,
                "artifact sink record exceeds its byte bound",
            )
            require(
                length <= self.remaining_bytes,
                "artifact sink exceeds its total byte bound",
            )
            checked = validate_artifact(artifact)
            key = (checked["name"], checked["version"])
            require(
                key in self._bound,
                "artifact is not in the reviewed registry plan",
            )
            planned = self._bound[key]
            require(
                checked["url"] == planned["url"]
                and checked["checksum"] == planned["checksum"],
                "artifact sink plan identity changed",
            )
            require(
                sha256_bytes(data) == planned["checksum"],
                "refusing to retain bytes that do not match the #42 checksum",
            )
            require(key not in self._records, "artifact was already stored")
            require(
                len(self._records) < self._max_files,
                "artifact sink exceeds its file bound",
            )
            total = self._bytes + length
            require(
                total <= self._max_total_bytes,
                "artifact sink exceeds its total byte bound",
            )
            filename = f"{checked['name']}-{checked['version']}.crate"
            record = {
                "name": checked["name"],
                "version": checked["version"],
                "sha256": planned["checksum"],
                "bytes": length,
            }
            descriptor = self._descriptor
            stage_name = None
            try:
                stage_name, stage_descriptor = self._create_stage(descriptor)
                try:
                    os.fchmod(stage_descriptor, 0o600)
                    self._write_all(stage_descriptor, data)
                    os.fsync(stage_descriptor)
                finally:
                    os.close(stage_descriptor)
                info = os.stat(
                    stage_name, dir_fd=descriptor, follow_symlinks=False
                )
                require(
                    stat.S_ISREG(info.st_mode),
                    "artifact sink staging record is not a regular file",
                )
                require(
                    info.st_uid == os.geteuid(),
                    "artifact sink staging record has an unexpected owner",
                )
                require(
                    stat.S_IMODE(info.st_mode) == 0o600,
                    "artifact sink staging record mode changed",
                )
                require(
                    info.st_size == length,
                    "artifact sink staging record length changed",
                )
                require(
                    self._staged_digest(descriptor, stage_name)
                    == planned["checksum"],
                    "artifact sink staging record digest changed",
                )
                try:
                    os.link(
                        stage_name,
                        filename,
                        src_dir_fd=descriptor,
                        dst_dir_fd=descriptor,
                        follow_symlinks=False,
                    )
                except FileExistsError as exc:
                    raise PreflightError(
                        "artifact sink record already exists; "
                        "refusing to overwrite"
                    ) from exc
            except BaseException:
                if stage_name is not None:
                    try:
                        os.remove(stage_name, dir_fd=descriptor)
                    except OSError:
                        pass
                raise

            # The no-replace link commits the checked inode under its final name.
            self._records[key] = record
            self._bytes = total
            try:
                os.remove(stage_name, dir_fd=descriptor)
            except FileNotFoundError:
                pass
            except OSError:
                self._cleanup_pending = True
                self._fail()
            return dict(record)
        except OSError as exc:
            self._fail()
            raise PreflightError(
                "artifact sink could not stage or publish an exclusive record"
            ) from exc
        except BaseException:
            self._fail()
            raise


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Let urllib fail the response, before it opens a new URL.


class FixedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS handler whose context comes only from the fixed TLS factory."""

    def __init__(self):
        super().__init__(context=fixed_tls_context())


def fixed_tls_context() -> ssl.SSLContext:
    """Create a verified TLS context that ignores ambient trust/keylog env.

    ``SSL_CERT_FILE``, ``SSL_CERT_DIR`` and ``SSLKEYLOGFILE`` are removed
    before the standard context is constructed and restored afterwards, so an
    environment override cannot redirect trust anchors or enable key logging.
    There is no fallback that disables certificate or hostname verification.
    """
    saved = {
        name: os.environ.pop(name)
        for name in TLS_ENVIRONMENT_OVERRIDES
        if name in os.environ
    }
    try:
        try:
            context = ssl.create_default_context()
        except (ssl.SSLError, OSError, ValueError) as exc:
            raise PreflightError(
                "fixed TLS context could not be created; refusing to continue"
            ) from exc
        try:
            context.minimum_version = ssl.TLSVersion.TLSv1_2
        except (ssl.SSLError, OSError, ValueError) as exc:
            raise PreflightError(
                "fixed TLS context cannot require TLS 1.2; refusing to continue"
            ) from exc
    finally:
        os.environ.update(saved)
    require(
        context.verify_mode == ssl.CERT_REQUIRED,
        "fixed TLS context does not require certificate verification",
    )
    require(
        context.check_hostname is True,
        "fixed TLS context does not require hostname verification",
    )
    require(
        context.minimum_version >= ssl.TLSVersion.TLSv1_2,
        "fixed TLS context weakened its minimum protocol version",
    )
    require(
        getattr(context, "keylog_filename", None) is None,
        "fixed TLS context enabled TLS key logging",
    )
    return context


def build_downloader() -> urllib.request.OpenerDirector:
    """Build a proxy-free, credential-free, redirect-refusing HTTPS opener."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
        FixedHTTPSHandler(),
    )
    # An empty ProxyHandler makes build_opener skip the default env-proxy
    # handler.  Python may not register the empty instance itself because it
    # installs no protocol method; either way no non-empty proxy is allowed.
    proxies = [
        handler
        for handler in opener.handlers
        if isinstance(handler, urllib.request.ProxyHandler)
    ]
    require(
        all(handler.proxies == {} for handler in proxies),
        "download opener proxy policy changed",
    )
    forbidden = (
        urllib.request.HTTPBasicAuthHandler,
        urllib.request.HTTPDigestAuthHandler,
        urllib.request.ProxyBasicAuthHandler,
        urllib.request.ProxyDigestAuthHandler,
        urllib.request.HTTPCookieProcessor,
    )
    require(
        not any(isinstance(handler, forbidden) for handler in opener.handlers),
        "download opener has an ambient credential handler",
    )
    https_handlers = [
        handler
        for handler in opener.handlers
        if isinstance(handler, FixedHTTPSHandler)
    ]
    require(
        len(https_handlers) == 1,
        "download opener does not have exactly one fixed HTTPS handler",
    )
    context = https_handlers[0]._context
    require(
        context is not None
        and context.verify_mode == ssl.CERT_REQUIRED
        and context.check_hostname is True
        and context.minimum_version >= ssl.TLSVersion.TLSv1_2
        and getattr(context, "keylog_filename", None) is None,
        "download opener TLS policy changed",
    )
    return opener


def download_registry_artifact(
    *,
    artifact: dict,
    opener: urllib.request.OpenerDirector,
    max_bytes: int,
    sink: VerifiedArtifactSink | None = None,
) -> dict:
    """Download one derived artifact in memory, bound, and verify its SHA-256.

    With no sink the verified bytes are discarded exactly as in the #58
    workflow.  A caller may pass a bound private sink to receive the exact
    verified bytes for a later same-job cold step.
    """
    checked = validate_artifact(artifact)
    url = checked["url"]
    expected = checked["checksum"]
    identity = f"{checked['name']} {checked['version']}"
    require(
        isinstance(max_bytes, int) and max_bytes > 0,
        "archive byte bound is invalid",
    )
    if sink is not None:
        require(
            callable(getattr(sink, "store", None)),
            "artifact sink interface changed",
        )
        require(
            isinstance(getattr(sink, "remaining_bytes", None), int),
            "artifact sink interface changed",
        )
        require(
            getattr(sink, "is_open", False) is True,
            "artifact sink is not open",
        )
        require(
            max_bytes <= MAX_ARCHIVE_BYTES,
            "retention byte bound exceeds the per-file cap",
        )
        require(
            max_bytes <= sink.remaining_bytes,
            "retention byte bound exceeds the sink budget",
        )
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    digest = hashlib.sha256()
    retained = bytearray() if sink is not None else None
    total = 0
    declared: int | None = None
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT) as response:
            require(
                response.status == 200,
                f"unexpected status downloading registry archive: {identity}",
            )
            require(
                response.geturl() == url,
                f"registry archive response URL changed: {identity}",
            )
            length_values = response.headers.get_all("Content-Length") or []
            require(
                len(length_values) <= 1,
                f"registry archive has multiple Content-Length headers: {identity}",
            )
            if length_values:
                raw_length = length_values[0].strip()
                require(
                    len(raw_length) <= 20
                    and re.fullmatch(r"[0-9]+", raw_length) is not None,
                    f"registry archive has an invalid Content-Length: {identity}",
                )
                declared = int(raw_length)
                require(
                    declared <= max_bytes,
                    f"registry archive exceeded its byte bound: {identity}",
                )
            while True:
                read_size = 64 * 1024
                if retained is not None:
                    # At the limit, probe one byte to distinguish EOF from overflow.
                    read_size = min(read_size, max(1, max_bytes - total))
                chunk = response.read(read_size)
                if chunk == b"":
                    break
                total += len(chunk)
                require(
                    total <= max_bytes,
                    f"registry archive exceeded its byte bound: {identity}",
                )
                digest.update(chunk)
                if retained is not None:
                    retained.extend(chunk)
    except http.client.HTTPException as exc:
        raise PreflightError(
            "HTTP framing error downloading registry archive: "
            f"{identity} ({type(exc).__name__})"
        ) from exc
    except OSError as exc:
        raise PreflightError(
            "could not download registry archive: "
            f"{identity} ({type(exc).__name__})"
        ) from exc
    if declared is not None:
        require(
            total == declared,
            "registry archive length mismatch (truncated): "
            f"{identity} expected {declared} bytes, received {total}",
        )
    require(total > 0, f"registry archive was empty: {identity}")
    actual = digest.hexdigest()
    require(
        actual == expected,
        f"registry archive checksum mismatch: {identity}",
    )
    if sink is not None:
        sink.store(checked, retained)
    return {
        "name": checked["name"],
        "version": checked["version"],
        "url": url,
        "sha256": actual,
        "bytes": total,
    }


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


def new_report() -> dict:
    return {
        "schema": 1,
        "kind": "d1-registry-intake",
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
        "registry": {},
        "failure": {},
        "checks": {},
        "limits": [
            "registry archives only: 638 crates.io crates; the 18 Git-pinned "
            "packages, 3 workspace packages and cold offline build are separate "
            "unproved work",
            "no candidate, #17, #31 or #36 execution, build, cache, accounts, "
            "sudo, lifecycle, cancellation, publish or deploy",
            "no client config, credentials, real user paths or application execution",
            "response chunks are hashed in memory; no archive is persisted and "
            "there is no cleanup step, so nothing is retained for a later build",
            "the fixed-origin downloader rejects redirects and disables proxy, "
            "auth, cookie and netrc handling; no OS per-host egress rule is claimed",
            "any Content-Length shortfall and HTTP framing/truncation error fails "
            "closed with the current package identity and verified count",
            "the 60-second request timeout is a socket-operation timeout, not a "
            "wall-clock deadline; the workflow's 45-minute job timeout bounds runtime",
            "the fixed TLS context ignores SSL_CERT_FILE, SSL_CERT_DIR and "
            "SSLKEYLOGFILE before creation, requires certificate/hostname "
            "verification and TLS >= 1.2 with no weaker fallback; integrity rests "
            "on the pinned Cargo.lock SHA-256 metadata, not certificate pinning",
        ],
    }


def write_report(report: dict) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        text = (
            json.dumps(
                {
                    "schema": 1,
                    "kind": "d1-registry-intake",
                    "status": "failed",
                    "reason": "report exceeded its reviewed bound",
                },
                sort_keys=True,
            )
            + "\n"
        )
    print(text, end="")


def finish(report: dict) -> None:
    report["finished_at"] = timestamp()
    write_report(report)


def run_intake(report: dict, *, sink: VerifiedArtifactSink | None = None) -> None:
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
        "registry_artifacts": REVIEWED_COUNTS["registry"],
    }
    report["checks"]["baseline_pins"] = True
    report["checks"]["reviewed_lock"] = True

    report["stage"] = "plan"
    artifacts = plan_registry_artifacts(ledger)
    plan_digest = artifacts_digest(artifacts)
    if sink is not None:
        require(
            callable(getattr(sink, "bind", None))
            and callable(getattr(sink, "store", None))
            and callable(getattr(sink, "close", None)),
            "artifact sink interface changed",
        )
        sink.bind(artifacts)
    report["plan"] = {
        "count": len(artifacts),
        "origin": REGISTRY_DOWNLOAD_ORIGIN,
        "set_sha256": plan_digest,
    }
    report["checks"]["registry_count"] = True
    report["checks"]["urls_derived"] = True

    report["stage"] = "download"
    total_bytes = 0
    verified = 0
    report["registry"] = {
        "origin": REGISTRY_DOWNLOAD_ORIGIN,
        "count": len(artifacts),
        "verified": verified,
        "bytes": total_bytes,
        "retained": sink is not None,
    }
    try:
        opener = build_downloader()
        for artifact in artifacts:
            report["registry"]["current"] = {
                "name": artifact["name"],
                "version": artifact["version"],
                "url": artifact["url"],
            }
            remaining = MAX_TOTAL_BYTES - total_bytes
            require(remaining > 0, "registry intake exceeded its total byte bound")
            download_arguments = {
                "artifact": artifact,
                "opener": opener,
                "max_bytes": min(MAX_ARCHIVE_BYTES, remaining),
            }
            if sink is not None:
                sink_remaining = getattr(sink, "remaining_bytes", None)
                require(
                    isinstance(sink_remaining, int),
                    "artifact sink interface changed",
                )
                require(sink_remaining > 0, "artifact sink byte budget exhausted")
                download_arguments["max_bytes"] = min(
                    download_arguments["max_bytes"], sink_remaining
                )
                download_arguments["sink"] = sink
            info = download_registry_artifact(**download_arguments)
            total_bytes += info["bytes"]
            verified += 1
            report["registry"]["verified"] = verified
            report["registry"]["bytes"] = total_bytes
            if sink is not None and sink.cleanup_pending:
                report["registry"]["cleanup_pending"] = True
                raise PreflightError(
                    "artifact was published but staging cleanup is pending"
                )
    finally:
        if sink is not None:
            sink.close()
    require(
        verified == len(artifacts) == REVIEWED_COUNTS["registry"],
        "registry intake did not verify the reviewed count",
    )
    require(
        total_bytes <= MAX_TOTAL_BYTES,
        "registry intake exceeded its total byte bound",
    )
    registry_report = {
        "origin": REGISTRY_DOWNLOAD_ORIGIN,
        "count": verified,
        "bytes": total_bytes,
        "set_sha256": plan_digest,
        "retained": sink is not None,
    }
    if sink is not None:
        require(
            getattr(sink, "count", None) == verified,
            "artifact sink record count does not match verified archives",
        )
        require(
            getattr(sink, "bytes", None) == total_bytes,
            "artifact sink byte total does not match verified archives",
        )
        registry_report["retained_count"] = verified
        registry_report["retained_bytes"] = total_bytes
    report["registry"] = registry_report
    report["checks"]["approved_https_origin"] = True
    report["checks"]["redirects_refused"] = True
    report["checks"]["fixed_tls_context"] = True
    report["checks"]["checksums_verified"] = True
    report["checks"]["download_bounds"] = True
    report["checks"]["archives_hashed_in_memory"] = True
    if sink is not None:
        report["checks"]["verified_bytes_retained_privately"] = True
        report["limits"] = [
            limit
            for limit in report["limits"]
            if "no archive is persisted" not in limit
        ] + [
            "verified archives were handed only to a caller-supplied private "
            "same-job artifact sink; the default workflow retains none, and "
            "nothing is extracted, emitted or committed"
        ]
    report["stage"] = "complete"
    report["status"] = "passed"
    if sink is None:
        report["reason"] = (
            "all 638 crates.io registry archives named by the reviewed #42 ledger "
            "were fetched from the fixed HTTPS origin without redirects, proxy, "
            "ambient credentials or candidate input, matched their pinned Cargo.lock "
            "SHA-256 inside the byte bounds, and were hashed in memory without "
            "persisting any archive"
        )
    else:
        report["reason"] = (
            "all 638 crates.io registry archives named by the reviewed #42 ledger "
            "were fetched from the fixed HTTPS origin without redirects, proxy, "
            "ambient credentials or candidate input, matched their pinned Cargo.lock "
            "SHA-256 inside the byte bounds, and were handed to the caller-supplied "
            "private same-job artifact sink as exclusive private records without "
            "extracting, emitting or committing any archive"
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
        require(not argv, "registry intake takes no arguments")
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
        registry = report.get("registry")
        current = None
        verified = 0
        count = REVIEWED_COUNTS["registry"]
        if isinstance(registry, dict):
            candidate = registry.get("current")
            if isinstance(candidate, dict):
                current = {
                    "name": candidate.get("name"),
                    "version": candidate.get("version"),
                }
            verified = registry.get("verified", 0)
            count = registry.get("count", count)
        report["failure"] = {
            "error": type(exc).__name__,
            "message": message,
            "artifact": current,
            "verified": verified,
            "count": count,
        }
        prefix = message[: MAX_FAILURE_MESSAGE // 2]
        detail = prefix
        if current is not None:
            detail = (
                f"{prefix} [artifact {current['name']} {current['version']}; "
                f"verified {verified} of {count}]"
            )
        report["reason"] = detail[:MAX_FAILURE_MESSAGE]
        exit_code = EXIT_FAILED
    finally:
        finish(report)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
