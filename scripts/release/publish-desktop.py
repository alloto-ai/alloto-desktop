#!/usr/bin/env python3
"""Publish one verified Alloto Desktop release to R2 and GitHub.

This is the live publication step of the tag-only desktop release. It is called
inside the formal macOS job that uses ``environment: release``; the workflow
serializes runs. The caller supplies the four final, already-verified bytes:

    ROOT/desktop/v<version>/<macos|windows>/<aarch64|x86_64>/<file>

and invokes:

    python3 scripts/release/publish-desktop.py \
        --stage ROOT --tag vX.Y.Z --commit SHA [--signer PATH]

The publisher is intentionally conservative and standard-library only:

* before writing, it requires a real tag-push context and an existing remote
  tag peeled to the reviewed commit, then checks the highest stable release
  known to GitHub and R2 and every existing immutable reference to the staged
  bytes; the tag and newest-stable checks are refreshed before draft creation,
  promotion, and each root manifest write;
* R2 versioned objects are create-only, byte-identical skips are allowed, and
  anything that differs is refused rather than overwritten;
* GitHub drafts are discovered through the authenticated release listing and
  corroborated by exact release id (the by-tag endpoint is published-only);
  release assets are staged on a draft, verified against the exact staged
  size/SHA-256, then published once; a published release is never republished
  and existing assets are never replaced;
* all four public ``https://dl.alloto.ai`` URLs are fetched and hashed before
  ``desktop/downloads.json`` is written; that manifest is the #116 generator
  output, with a canonical UTC ``published_at`` from GitHub;
* ``desktop/latest.json`` is optional. With ``UPDATE_SIGNING_KEY`` absent it is
  left untouched. When present, the existing normal ``alloto-update-sign``
  helper signs the exact WIRE payload and detached artifact signatures; the
  previous authenticated generation is verified by re-signing the exact
  payload with the same key (no custom crypto), incremented by one, and reused
  byte-for-byte when the same content is retried. ``latest.json`` is always the
  last write;
* root manifests are conditional (``If-Match`` / ``If-None-Match``) with
  ``Cache-Control: public, max-age=300`` and a stale writer fails closed.

There are no network calls at import time and no production clients or secrets
are touched by the tests. Every refusal is identified by a stable code; no
private key, access key, account id, bucket, or token is ever printed.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import http.client
import importlib.util
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping
from urllib.parse import quote, urljoin, urlsplit

TARGETS = ("macos-aarch64", "macos-x86_64", "windows-x86_64", "windows-aarch64")
TARGET_PARTS = tuple(tuple(target.split("-", 1)) for target in TARGETS)
ARCHES = ("aarch64", "x86_64")
OPERATING_SYSTEMS = ("macos", "windows")

REPOSITORY = "alloto-ai/alloto-desktop"
PUBLIC_ORIGIN = "https://dl.alloto.ai"
DOWNLOADS_KEY = "desktop/downloads.json"
LATEST_KEY = "desktop/latest.json"
NOTES_PREFIX = "https://github.com/alloto-ai/alloto-desktop/releases/tag"

CATALOG_SCHEMA = "alloto-desktop-update-catalog/v1"
ENVELOPE_SCHEMA = "alloto-desktop-update-envelope/v1"
DOWNLOADS_SCHEMA = "alloto-desktop-downloads/v1"

MAX_ARTIFACT_BYTES = 4 * 1024 * 1024 * 1024
MAX_ENVELOPE_BYTES = 768 * 1024
MAX_PAYLOAD_BYTES = 512 * 1024
MAX_RELEASES = 64
MAX_ARTIFACTS_PER_RELEASE = 16

CACHE_IMMUTABLE = "public, max-age=31536000, immutable"
CACHE_ROOT = "public, max-age=300"

STABLE_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
TAG_VERSION = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
PUBLISHED_AT = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
COMMIT = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
LOWER_SHA256 = re.compile(r"^[0-9a-f]{64}$")
SAFE_CREDENTIAL = re.compile(r"^[A-Za-z0-9._~+/=-]{1,512}$")

MINIMUM_OS = {
    "macos": {"major": 12, "minor": 0, "patch": 0, "build": 0},
    "windows": {"major": 10, "minor": 0, "patch": 18362, "build": 0},
}

USER_AGENT = "alloto-desktop-publish/1"
EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()
GITHUB_ASSET_HOSTS = (
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
)


class PublishError(ValueError):
    """A refused publication step, identified by a stable code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def refuse(code: str, message: str) -> None:
    raise PublishError(code, message)


# ---------------------------------------------------------------------------
# Wire/version helpers
# ---------------------------------------------------------------------------


def version_parts(value: Any, code: str, label: str) -> tuple[int, int, int]:
    if not isinstance(value, str):
        refuse(code, f"{label} must be a stable semantic version string")
    match = STABLE_VERSION.fullmatch(value)
    if not match:
        refuse(code, f"{label} must be a stable semantic version, got {value!r}")
    return tuple(int(part) for part in match.groups())


def parse_tag(tag: Any) -> str:
    if not isinstance(tag, str):
        refuse("tag_invalid", "the release tag must be a string")
    match = TAG_VERSION.fullmatch(tag)
    if not match:
        refuse("tag_invalid", f"the release tag must be v<stable-semver>, got {tag!r}")
    return tag[1:]


def validate_commit(commit: Any) -> str:
    if not isinstance(commit, str) or not COMMIT.fullmatch(commit):
        refuse("commit_invalid", "the commit must be a full lowercase 40- or 64-hex SHA")
    return commit


def validate_wire_path(value: Any, version: str) -> str:
    if not isinstance(value, str) or not value:
        refuse("artifact_path", "an artifact path must be a non-empty string")
    if len(value.encode("utf-8", "ignore")) > 256 or not value.isascii():
        refuse("artifact_path", "an artifact path must be ASCII and at most 256 bytes")
    if any(not (character.isascii() and (character.isalnum() or character in "/._-")) for character in value):
        refuse("artifact_path", "an artifact path contains an unsafe character")
    components = value.split("/")
    for component in components:
        if not component:
            refuse("artifact_path", "an artifact path contains an empty component")
        if len(component) > 128:
            refuse("artifact_path", "an artifact path component is longer than 128 bytes")
        if component == "." or component == ".." or component.startswith("."):
            refuse("artifact_path", "an artifact path contains a dot or hidden component")
    prefix = f"v{version}/"
    if not value.startswith(prefix):
        refuse("artifact_path", f"an artifact path must start with {prefix}")
    file_name = value.rsplit("/", 1)[-1]
    if not file_name:
        refuse("artifact_path", "an artifact path has no file name")
    return file_name


def public_url(path: str) -> str:
    return f"{PUBLIC_ORIGIN}/desktop/{path}"


def notes_url(tag: str) -> str:
    return f"{NOTES_PREFIX}/{tag}"


def normalize_published_at(value: Any) -> str:
    if not isinstance(value, str) or not value:
        refuse("published_at_invalid", "GitHub did not return a release publication time")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        refuse("published_at_invalid", "GitHub returned a malformed release publication time")
    if parsed.tzinfo is None:
        refuse("published_at_invalid", "the release publication time has no UTC offset")
    canonical = parsed.astimezone(timezone.utc).replace(microsecond=0)
    return canonical.strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Strict JSON/base64 helpers
# ---------------------------------------------------------------------------


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def strict_json_loads(data: bytes, code: str, label: str) -> Any:
    try:
        return json.loads(data, object_pairs_hook=_no_duplicate_keys)
    except (UnicodeError, ValueError, json.JSONDecodeError) as error:
        refuse(code, f"{label} is not valid JSON: {error}")


def exact_object(value: Any, keys: Iterable[str], code: str, label: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        refuse(code, f"{label} must be a JSON object")
    expected = set(keys)
    actual = set(value)
    if actual != expected:
        missing = sorted(expected - actual)
        extra = sorted(actual - expected)
        refuse(code, f"{label} has the wrong fields (missing={missing}, extra={extra})")
    return value


def is_integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_credential(value: Any, code: str, label: str) -> str:
    """Reject control characters before a credential can enter an HTTP header."""
    if not isinstance(value, str) or not SAFE_CREDENTIAL.fullmatch(value):
        refuse(code, f"{label} is malformed; refusing to place it in a header")
    return value


def decode_base64(value: Any, code: str, label: str, length: int | None = None) -> bytes:
    if not isinstance(value, str) or not value:
        refuse(code, f"{label} must be a non-empty base64 string")
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeError, ValueError):
        refuse(code, f"{label} is not valid standard base64")
    if base64.b64encode(raw).decode("ascii") != value:
        refuse(code, f"{label} is not canonical standard base64")
    if length is not None and len(raw) != length:
        refuse(code, f"{label} must decode to exactly {length} bytes")
    return raw


# ---------------------------------------------------------------------------
# Staged bytes
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Artifact:
    target: str
    os: str
    arch: str
    name: str
    path: str
    source: Path
    size: int
    sha256: str


def sha256_file(path: Path) -> tuple[int, str]:
    try:
        with path.open("rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                refuse("stage_file", f"staged artifact is not a regular file: {path.name}")
            hasher = hashlib.sha256()
            total = 0
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
                total += len(chunk)
            if total != info.st_size:
                refuse("stage_changed", f"staged artifact changed while it was read: {path.name}")
            return info.st_size, hasher.hexdigest()
    except OSError as error:
        refuse("stage_file", f"staged artifact is missing or unreadable: {path.name}: {error}")


def _require_real_directory(path: Path, code: str, label: str) -> None:
    if path.is_symlink() or not path.is_dir():
        refuse(code, f"{label} must be a real directory")


def load_stage(root: Any, version: str) -> dict[str, Artifact]:
    stage_root = Path(root)
    if not stage_root.is_dir():
        refuse("stage_missing", f"stage root is not a directory: {stage_root}")
    desktop = stage_root / "desktop"
    _require_real_directory(desktop, "stage_layout", "the stage desktop directory")

    entries = sorted(desktop.iterdir(), key=lambda path: path.name)
    expected_version = f"v{version}"
    if [entry.name for entry in entries] != [expected_version]:
        refuse("stage_layout", f"the stage desktop directory must contain exactly {expected_version}")
    version_dir = entries[0]
    _require_real_directory(version_dir, "stage_layout", "the staged version directory")

    os_entries = sorted(version_dir.iterdir(), key=lambda path: path.name)
    if [entry.name for entry in os_entries] != list(OPERATING_SYSTEMS):
        refuse("stage_layout", f"the staged version must contain exactly {OPERATING_SYSTEMS}")

    artifacts: dict[str, Artifact] = {}
    names: set[str] = set()
    for os_name in OPERATING_SYSTEMS:
        os_dir = version_dir / os_name
        _require_real_directory(os_dir, "stage_layout", f"the staged {os_name} directory")
        arch_entries = sorted(os_dir.iterdir(), key=lambda path: path.name)
        if [entry.name for entry in arch_entries] != list(ARCHES):
            refuse("stage_layout", f"the staged {os_name} directory must contain exactly {ARCHES}")
        for arch in ARCHES:
            arch_dir = os_dir / arch
            _require_real_directory(arch_dir, "stage_layout", f"the staged {os_name}/{arch} directory")
            files = sorted(arch_dir.iterdir(), key=lambda path: path.name)
            if len(files) != 1:
                refuse("stage_layout", f"the staged {os_name}/{arch} directory must contain exactly one file")
            source = files[0]
            if source.is_symlink() or not source.is_file():
                refuse("stage_layout", f"the staged {os_name}/{arch} entry must be a regular file")
            path = f"v{version}/{os_name}/{arch}/{source.name}"
            file_name = validate_wire_path(path, version)
            if source.name != file_name or source.name in names:
                refuse("stage_layout", "staged artifact file names must be unique and safe")
            names.add(source.name)
            size, digest = sha256_file(source)
            if size < 1 or size > MAX_ARTIFACT_BYTES:
                refuse("stage_size", f"staged artifact {source.name} is outside the wire size bounds")
            target = f"{os_name}-{arch}"
            artifacts[target] = Artifact(
                target=target,
                os=os_name,
                arch=arch,
                name=source.name,
                path=path,
                source=source,
                size=size,
                sha256=digest,
            )
    if set(artifacts) != set(TARGETS):
        refuse("stage_layout", f"the stage must contain exactly {TARGETS}")
    return artifacts


def ordered_artifacts(artifacts: Mapping[str, Artifact]) -> list[Artifact]:
    return [artifacts[target] for target in TARGETS]


# ---------------------------------------------------------------------------
# WIRE payload validation (the signature is checked separately)
# ---------------------------------------------------------------------------


def validate_payload(payload: Any) -> None:
    exact_object(payload, ("schema", "generation", "releases"), "catalog_invalid", "catalog payload")
    if payload["schema"] != CATALOG_SCHEMA:
        refuse("catalog_invalid", "the catalog payload schema is not alloto-desktop-update-catalog/v1")
    generation = payload["generation"]
    if not is_integer(generation) or generation < 1 or generation > 2**64 - 1:
        refuse("catalog_invalid", "the catalog generation must be a u64 of at least 1")
    releases = payload["releases"]
    if not isinstance(releases, list) or not 1 <= len(releases) <= MAX_RELEASES:
        refuse("catalog_invalid", f"the catalog must contain 1 to {MAX_RELEASES} releases")

    previous: tuple[int, int, int] | None = None
    all_paths: set[str] = set()
    for release in releases:
        exact_object(release, ("version", "artifacts"), "catalog_invalid", "catalog release")
        version = release["version"]
        parts = version_parts(version, "catalog_invalid", "catalog release version")
        if previous is not None and parts <= previous:
            refuse("catalog_invalid", "catalog releases must be in strictly ascending order")
        previous = parts
        items = release["artifacts"]
        if not isinstance(items, list) or not 1 <= len(items) <= MAX_ARTIFACTS_PER_RELEASE:
            refuse("catalog_invalid", f"a release must contain 1 to {MAX_ARTIFACTS_PER_RELEASE} artifacts")

        targets: set[tuple[str, str]] = set()
        file_names: set[str] = set()
        for item in items:
            exact_object(
                item,
                ("os", "arch", "minimum_os", "path", "size", "sha256", "signature"),
                "catalog_invalid",
                "catalog artifact",
            )
            os_name = item["os"]
            arch = item["arch"]
            if os_name not in OPERATING_SYSTEMS or arch not in ARCHES:
                refuse("catalog_invalid", "a catalog artifact has an unknown os or arch")
            if (os_name, arch) in targets:
                refuse("catalog_invalid", "a catalog release has a duplicate os/arch target")
            targets.add((os_name, arch))

            exact_object(
                item["minimum_os"],
                ("major", "minor", "patch", "build"),
                "catalog_invalid",
                "catalog minimum_os",
            )
            minimum = item["minimum_os"]
            if any(not is_integer(minimum[field]) or not 0 <= minimum[field] <= 2**32 - 1 for field in minimum):
                refuse("catalog_invalid", "catalog minimum_os fields must be u32 numbers")
            floor = MINIMUM_OS[os_name]
            if tuple(minimum[field] for field in ("major", "minor", "patch", "build")) < tuple(
                floor[field] for field in ("major", "minor", "patch", "build")
            ):
                refuse("catalog_invalid", "a catalog minimum_os is below the platform floor")

            path = item["path"]
            file_name = validate_wire_path(path, version)
            if path in all_paths:
                refuse("catalog_invalid", "a catalog artifact path is duplicated")
            all_paths.add(path)
            if file_name in file_names:
                refuse("catalog_invalid", "a catalog release has a duplicate file name")
            file_names.add(file_name)

            size = item["size"]
            if not is_integer(size) or not 1 <= size <= MAX_ARTIFACT_BYTES:
                refuse("catalog_invalid", "a catalog artifact size is outside the wire bounds")
            if not isinstance(item["sha256"], str) or not LOWER_SHA256.fullmatch(item["sha256"]):
                refuse("catalog_invalid", "a catalog artifact sha256 is not 64 lowercase hex characters")
            decode_base64(item["signature"], "catalog_invalid", "catalog artifact signature", 64)


def parse_envelope(data: bytes) -> tuple[bytes, bytes, Mapping[str, Any]]:
    if len(data) > MAX_ENVELOPE_BYTES:
        refuse("catalog_invalid", "the catalog envelope exceeds 768 KiB")
    document = strict_json_loads(data, "catalog_invalid", "the catalog envelope")
    exact_object(document, ("schema", "payload", "signature"), "catalog_invalid", "the catalog envelope")
    if document["schema"] != ENVELOPE_SCHEMA:
        refuse("catalog_invalid", "the catalog envelope schema is wrong")
    payload = decode_base64(document["payload"], "catalog_invalid", "the catalog payload")
    if len(payload) > MAX_PAYLOAD_BYTES:
        refuse("catalog_invalid", "the catalog payload exceeds 512 KiB")
    signature = decode_base64(document["signature"], "catalog_invalid", "the catalog signature", 64)
    return payload, signature, document


def validate_downloads(document: Any) -> str:
    exact_object(
        document,
        ("schema", "version", "published_at", "notes_url", "downloads"),
        "downloads_invalid",
        "downloads.json",
    )
    if document["schema"] != DOWNLOADS_SCHEMA:
        refuse("downloads_invalid", "downloads.json has the wrong schema")
    version = document["version"]
    version_parts(version, "downloads_invalid", "downloads.json version")
    published_at = document["published_at"]
    if not isinstance(published_at, str) or not PUBLISHED_AT.fullmatch(published_at):
        refuse("downloads_invalid", "downloads.json published_at must be a UTC second ending in Z")
    try:
        datetime.strptime(published_at, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        refuse("downloads_invalid", "downloads.json published_at is not a real UTC timestamp")
    if document["notes_url"] != notes_url(f"v{version}"):
        refuse("downloads_invalid", "downloads.json notes_url does not match the release tag")

    rows = document["downloads"]
    if not isinstance(rows, list) or len(rows) != len(TARGETS):
        refuse("downloads_invalid", f"downloads.json must contain exactly {len(TARGETS)} rows")
    for (os_name, arch), row in zip(TARGET_PARTS, rows):
        exact_object(row, ("os", "arch", "url", "size", "sha256"), "downloads_invalid", "downloads.json row")
        if row["os"] != os_name or row["arch"] != arch:
            refuse("downloads_invalid", "downloads.json rows are not in the fixed target order")
        prefix = f"{PUBLIC_ORIGIN}/desktop/"
        url = row["url"]
        if not isinstance(url, str) or not url.startswith(prefix):
            refuse("downloads_invalid", "downloads.json has an unexpected artifact URL")
        validate_wire_path(url[len(prefix) :], version)
        if not is_integer(row["size"]) or row["size"] < 1:
            refuse("downloads_invalid", "downloads.json has an invalid artifact size")
        if not isinstance(row["sha256"], str) or not LOWER_SHA256.fullmatch(row["sha256"]):
            refuse("downloads_invalid", "downloads.json has an invalid artifact sha256")
    return version


# ---------------------------------------------------------------------------
# Publication lock
# ---------------------------------------------------------------------------


@contextmanager
def publish_lock(key: str) -> Iterable[None]:
    try:
        import fcntl
    except ImportError:  # pragma: no cover - non-POSIX operator error
        refuse("lock_unavailable", "an exclusive publication lock is not available on this platform")
        raise AssertionError("unreachable")
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    lock_path = Path(tempfile.gettempdir()) / f"alloto-desktop-publish-{digest}.lock"
    try:
        descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    except OSError as error:
        refuse("lock_unavailable", f"could not create the publication lock: {error}")
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)


# ---------------------------------------------------------------------------
# R2 client
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class StoredObject:
    body: bytes | None
    etag: str | None
    size: int
    sha256_meta: str | None = None
    content_type: str | None = None
    cache_control: str | None = None


class R2Conflict(PublishError):
    def __init__(self) -> None:
        super().__init__("r2_conflict", "a conditional R2 write lost the compare-and-swap")


class R2Error(PublishError):
    def __init__(self, status: int) -> None:
        super().__init__("r2_error", f"R2 returned HTTP {status}")


class R2Client:
    """Minimal SigV4 S3 client for the two exact R2 environment names."""

    def __init__(self, account: str, bucket: str, access_key: str, secret_key: str) -> None:
        self._host = f"{account}.r2.cloudflarestorage.com"
        self._bucket = bucket
        self._access_key = validate_credential(access_key, "r2_config", "the R2 access key id")
        self._secret_key = validate_credential(secret_key, "r2_config", "the R2 secret access key")
        self._timeout = 300

    def __repr__(self) -> str:  # never expose the account, bucket, or credentials
        return "R2Client(<redacted>)"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "R2Client":
        names = ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY", "R2_ACCOUNT_ID", "R2_BUCKET")
        missing = [name for name in names if not env.get(name)]
        if missing:
            refuse("r2_config", "missing required R2 environment variable(s): " + ", ".join(missing))
        account, bucket = env[names[2]], env[names[3]]
        if not re.fullmatch(r"[A-Za-z0-9]+", account):
            refuse("r2_config", "the R2 account id is malformed")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            refuse("r2_config", "the R2 bucket name is malformed")
        return cls(account, bucket, env[names[0]], env[names[1]])

    def _signed_headers(
        self,
        method: str,
        path: str,
        payload_sha256: str,
        extra: Mapping[str, str],
    ) -> dict[str, str]:
        now = datetime.now(timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        region, service = "auto", "s3"

        headers = {str(key): str(value) for key, value in extra.items()}
        headers["host"] = self._host
        headers["x-amz-date"] = amz_date
        headers["x-amz-content-sha256"] = payload_sha256
        lowered = {key.lower(): value for key, value in headers.items()}
        canonical_headers = ""
        for name in sorted(lowered):
            canonical_headers += f"{name}:{' '.join(lowered[name].strip().split())}\n"
        signed_headers = ";".join(sorted(lowered))
        canonical_request = "\n".join(
            [method.upper(), path, "", canonical_headers, signed_headers, payload_sha256]
        )
        scope = f"{date_stamp}/{region}/{service}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )
        key = hmac.new(("AWS4" + self._secret_key).encode("utf-8"), date_stamp.encode("utf-8"), hashlib.sha256).digest()
        key = hmac.new(key, region.encode("utf-8"), hashlib.sha256).digest()
        key = hmac.new(key, service.encode("utf-8"), hashlib.sha256).digest()
        key = hmac.new(key, b"aws4_request", hashlib.sha256).digest()
        signature = hmac.new(key, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        headers["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._access_key}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return headers

    def _request(
        self,
        method: str,
        key: str,
        *,
        payload_sha256: str,
        body: Any = None,
        extra: Mapping[str, str] | None = None,
        ok: tuple[int, ...] = (200, 204),
        max_bytes: int | None = None,
    ) -> tuple[http.client.HTTPMessage, bytes] | None:
        path = "/" + quote(f"{self._bucket}/{key}", safe="/-_.~")
        headers = self._signed_headers(method, path, payload_sha256, extra or {})
        connection = http.client.HTTPSConnection(self._host, timeout=self._timeout)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            status = response.status
            response_headers = response.headers
            if status in (200, 201, 204):
                data = response.read() if max_bytes is None else response.read(max_bytes + 1)
                if max_bytes is not None and len(data) > max_bytes:
                    refuse("r2_object_too_large", "an R2 manifest object exceeds the bounded read limit")
            else:
                data = b""
        except PublishError:
            raise
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise PublishError("r2_error", f"R2 connection failed: {error.__class__.__name__}") from None
        finally:
            connection.close()
        if status == 404:
            return None
        if status == 412:
            raise R2Conflict()
        if status not in ok:
            raise R2Error(status)
        return response_headers, data

    def head(self, key: str) -> StoredObject | None:
        result = self._request("HEAD", key, payload_sha256=EMPTY_SHA256)
        if result is None:
            return None
        headers, _ = result
        return StoredObject(
            body=None,
            etag=headers.get("ETag"),
            size=int(headers.get("Content-Length") or 0),
            sha256_meta=headers.get("x-amz-meta-sha256"),
            content_type=headers.get("Content-Type"),
            cache_control=headers.get("Cache-Control"),
        )

    def get_bytes(self, key: str, limit: int) -> StoredObject | None:
        result = self._request("GET", key, payload_sha256=EMPTY_SHA256, max_bytes=limit)
        if result is None:
            return None
        headers, body = result
        return StoredObject(
            body=body,
            etag=headers.get("ETag"),
            size=int(headers.get("Content-Length") or len(body)),
            sha256_meta=headers.get("x-amz-meta-sha256"),
            content_type=headers.get("Content-Type"),
            cache_control=headers.get("Cache-Control"),
        )

    def hash_object(self, key: str, expected_size: int) -> tuple[int, str]:
        path = "/" + quote(f"{self._bucket}/{key}", safe="/-_.~")
        headers = self._signed_headers("GET", path, EMPTY_SHA256, {})
        connection = http.client.HTTPSConnection(self._host, timeout=self._timeout)
        try:
            connection.request("GET", path, headers=headers)
            response = connection.getresponse()
            if response.status == 404:
                refuse("r2_missing", "an R2 artifact disappeared while it was being verified")
            if response.status != 200:
                raise R2Error(response.status)
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    refuse("r2_object_too_large", "an R2 artifact exceeds its recorded size")
                hasher.update(chunk)
        except PublishError:
            raise
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise PublishError("r2_error", f"R2 connection failed: {error.__class__.__name__}") from None
        finally:
            connection.close()
        return total, hasher.hexdigest()

    def put_file(
        self,
        key: str,
        source: Path,
        size: int,
        sha256: str,
        *,
        content_type: str,
        cache_control: str,
        if_match: str | None = None,
        if_none_match: bool = False,
    ) -> None:
        extra = {
            "Content-Type": content_type,
            "Cache-Control": cache_control,
            "Content-Length": str(size),
            "x-amz-meta-sha256": sha256,
        }
        if if_match is not None:
            extra["If-Match"] = if_match
        if if_none_match:
            extra["If-None-Match"] = "*"
        try:
            with source.open("rb") as handle:
                self._request("PUT", key, payload_sha256=sha256, body=handle, extra=extra, ok=(200, 201, 204))
        except OSError as error:
            raise PublishError("r2_error", f"staged artifact is unreadable: {error.__class__.__name__}") from None

    def put_bytes(
        self,
        key: str,
        body: bytes,
        *,
        content_type: str,
        cache_control: str,
        if_match: str | None = None,
        if_none_match: bool = False,
    ) -> None:
        extra = {
            "Content-Type": content_type,
            "Cache-Control": cache_control,
            "Content-Length": str(len(body)),
        }
        if if_match is not None:
            extra["If-Match"] = if_match
        if if_none_match:
            extra["If-None-Match"] = "*"
        self._request(
            "PUT",
            key,
            payload_sha256=hashlib.sha256(body).hexdigest(),
            body=body,
            extra=extra,
            ok=(200, 201, 204),
        )


# ---------------------------------------------------------------------------
# GitHub client
# ---------------------------------------------------------------------------


class GitHubError(PublishError):
    def __init__(self, status: int) -> None:
        super().__init__("github_error", f"GitHub returned HTTP {status}")


def github_json(data: bytes, label: str) -> Any:
    try:
        return json.loads(data)
    except (UnicodeError, ValueError, json.JSONDecodeError):
        refuse("github_error", f"GitHub returned a malformed {label}")


class GitHubClient:
    def __init__(self, token: str, repository: str = REPOSITORY) -> None:
        self._token = validate_credential(token, "gh_token_invalid", "the GitHub token")
        self._repository = repository

    def __repr__(self) -> str:  # never expose the token
        return "GitHubClient(<redacted>)"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "GitHubClient":
        token = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN")
        if not token:
            refuse("gh_token_missing", "GITHUB_TOKEN or GH_TOKEN is required")
        repository = env.get("GITHUB_REPOSITORY")
        if repository is not None and repository != REPOSITORY:
            refuse("repository_mismatch", f"this publisher only publishes {REPOSITORY}")
        return cls(token=token)

    def _request(
        self,
        method: str,
        url: str,
        *,
        body: Any = None,
        headers: Mapping[str, str] | None = None,
        ok: tuple[int, ...] = (200,),
    ) -> tuple[Any, bytes] | None:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname not in ("api.github.com", "uploads.github.com"):
            refuse("github_error", "the GitHub request URL is not an official HTTPS endpoint")
        request_headers = {
            "Host": parts.netloc,
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Authorization": f"Bearer {self._token}",
        }
        request_headers.update(headers or {})
        path = parts.path + (f"?{parts.query}" if parts.query else "")
        connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=300)
        try:
            connection.request(method, path, body=body, headers=request_headers)
            response = connection.getresponse()
            data = response.read()
            status = response.status
            response_headers = response.headers
        except PublishError:
            raise
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise PublishError("github_error", f"GitHub connection failed: {error.__class__.__name__}") from None
        finally:
            connection.close()
        if status == 404:
            return None
        if status not in ok:
            raise GitHubError(status)
        return response_headers, data

    @property
    def _api(self) -> str:
        return f"https://api.github.com/repos/{self._repository}"

    def get_tag_commit(self, tag: str) -> str | None:
        result = self._request(
            "GET", f"{self._api}/git/ref/tags/{quote(tag, safe='')}", ok=(200,)
        )
        if result is None:
            return None
        _, data = result
        document = github_json(data, "tag ref")
        target = document.get("object")
        if not isinstance(target, Mapping):
            refuse("github_error", "the GitHub tag ref has no object")
        sha = target.get("sha")
        kind = target.get("type")
        if kind == "commit" and isinstance(sha, str):
            return sha
        if kind == "tag" and isinstance(sha, str):
            nested = self._request("GET", f"{self._api}/git/tags/{sha}", ok=(200,))
            if nested is None:
                refuse("github_error", "the annotated tag object is missing")
            inner = github_json(nested[1], "tag object").get("object")
            if (
                isinstance(inner, Mapping)
                and inner.get("type") == "commit"
                and isinstance(inner.get("sha"), str)
            ):
                return inner["sha"]
        refuse("github_error", "the GitHub tag ref does not resolve to a commit")

    def list_releases(self) -> list[Mapping[str, Any]]:
        """List releases including drafts (requires the authenticated API)."""
        result: list[Mapping[str, Any]] = []
        for page in range(1, 6):
            response = self._request(
                "GET", f"{self._api}/releases?per_page=100&page={page}", ok=(200,)
            )
            if response is None:
                break
            items = github_json(response[1], "release list")
            if not isinstance(items, list):
                refuse("github_error", "the GitHub release list is not an array")
            for item in items:
                if isinstance(item, Mapping):
                    result.append(item)
            if len(items) < 100:
                break
        return result

    def list_stable_releases(self) -> list[Mapping[str, Any]]:
        result: list[Mapping[str, Any]] = []
        for item in self.list_releases():
            if item.get("draft") or item.get("prerelease"):
                continue
            tag = item.get("tag_name")
            if isinstance(tag, str) and TAG_VERSION.fullmatch(tag):
                result.append(item)
        return result

    def get_release_by_id(self, release_id: Any) -> Mapping[str, Any] | None:
        if not is_integer(release_id) or release_id < 1:
            refuse("gh_release_mismatch", "a GitHub release id is malformed")
        result = self._request("GET", f"{self._api}/releases/{release_id}", ok=(200,))
        if result is None:
            return None
        document = github_json(result[1], "release")
        if not isinstance(document, Mapping):
            refuse("github_error", "the GitHub release response is not an object")
        return document

    def find_release_by_tag(self, tag: str) -> Mapping[str, Any] | None:
        # GET /releases/tags/{tag} is published-only; drafts are discovered
        # through the authenticated release listing and corroborated by id.
        candidates = [item for item in self.list_releases() if item.get("tag_name") == tag]
        if not candidates:
            return None
        if len(candidates) != 1:
            refuse("gh_release_ambiguous", "GitHub returned more than one release for the tag")
        release_id = candidates[0].get("id")
        document = self.get_release_by_id(release_id)
        if document is None:
            refuse("gh_release_missing", "the listed GitHub release disappeared")
        if document.get("id") != release_id or document.get("tag_name") != tag:
            refuse("gh_release_mismatch", "the corroborated GitHub release does not match the listing")
        return document

    def create_draft_release(self, tag: str, commit: str) -> Mapping[str, Any]:
        body = json.dumps(
            {
                "tag_name": tag,
                "name": tag,
                "draft": True,
                "prerelease": False,
                "target_commitish": commit,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        result = self._request(
            "POST",
            f"{self._api}/releases",
            body=body,
            headers={"Content-Type": "application/json"},
            ok=(201,),
        )
        if result is None:
            refuse("github_error", "GitHub did not create the draft release")
        release = github_json(result[1], "draft release")
        if (
            not isinstance(release, Mapping)
            or release.get("draft") is not True
            or release.get("tag_name") != tag
            or not is_integer(release.get("id"))
            or release["id"] < 1
        ):
            refuse("github_error", "GitHub did not return a valid draft release")
        return release

    def upload_asset(self, release_id: Any, name: str, source: Path) -> Mapping[str, Any]:
        if not is_integer(release_id) or release_id < 1:
            refuse("gh_release_mismatch", "a GitHub release id is malformed")
        try:
            size = source.stat().st_size
            handle = source.open("rb")
        except OSError as error:
            refuse("stage_file", f"staged artifact is unreadable: {error.__class__.__name__}")
        with handle:
            result = self._request(
                "POST",
                f"https://uploads.github.com/repos/{self._repository}/releases/{release_id}/assets"
                f"?name={quote(name, safe='')}",
                body=handle,
                headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Length": str(size),
                },
                ok=(201,),
            )
        if result is None:
            refuse("github_error", "GitHub did not upload a release asset")
        asset = github_json(result[1], "release asset")
        if not isinstance(asset, Mapping) or asset.get("name") != name:
            refuse("github_error", "GitHub returned an unexpected release asset")
        return asset

    def publish_release(self, release_id: Any) -> Mapping[str, Any]:
        if not is_integer(release_id) or release_id < 1:
            refuse("gh_release_mismatch", "a GitHub release id is malformed")
        body = b'{"draft":false}'
        result = self._request(
            "PATCH",
            f"{self._api}/releases/{release_id}",
            body=body,
            headers={"Content-Type": "application/json"},
            ok=(200,),
        )
        if result is None:
            refuse("github_error", "GitHub did not publish the release")
        release = github_json(result[1], "published release")
        if (
            not isinstance(release, Mapping)
            or release.get("draft") is not False
            or release.get("id") != release_id
        ):
            refuse("gh_publish_failed", "GitHub did not publish the release")
        return release

    def hash_asset(self, asset: Mapping[str, Any]) -> tuple[int, str]:
        digest = asset.get("digest")
        size = asset.get("size")
        if isinstance(digest, str) and digest.startswith("sha256:") and is_integer(size):
            if not LOWER_SHA256.fullmatch(digest[7:]):
                refuse("gh_asset_conflict", "a GitHub asset digest is malformed")
            return size, digest[7:]
        url = asset.get("browser_download_url")
        if not isinstance(url, str) or not is_integer(size) or size < 0:
            refuse("gh_asset_unverifiable", "a GitHub asset has no digest and no download URL")
        return self._hash_url(url, size)

    def _hash_url(self, url: str, expected_size: int) -> tuple[int, str]:
        current = url
        for _ in range(6):
            parts = urlsplit(current)
            if parts.scheme != "https" or parts.hostname not in GITHUB_ASSET_HOSTS:
                refuse("gh_asset_unverifiable", "a GitHub asset download left the official hosts")
            connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=300)
            try:
                path = parts.path + (f"?{parts.query}" if parts.query else "")
                connection.request(
                    "GET",
                    path,
                    headers={"Host": parts.netloc, "User-Agent": USER_AGENT, "Accept": "*/*"},
                )
                response = connection.getresponse()
                if response.status in (301, 302, 303, 307, 308):
                    location = response.getheader("Location")
                    if not location:
                        refuse("gh_asset_unverifiable", "a GitHub asset redirect has no Location")
                    current = urljoin(current, location)
                    continue
                if response.status != 200:
                    raise GitHubError(response.status)
                hasher = hashlib.sha256()
                total = 0
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_size:
                        refuse("gh_asset_conflict", "a GitHub asset exceeds its recorded size")
                    hasher.update(chunk)
                return total, hasher.hexdigest()
            except PublishError:
                raise
            except (OSError, ValueError, http.client.HTTPException) as error:
                raise PublishError("github_error", f"GitHub connection failed: {error.__class__.__name__}") from None
            finally:
                connection.close()
        refuse("gh_asset_unverifiable", "a GitHub asset redirect chain is too long")


# ---------------------------------------------------------------------------
# Local signing helper
# ---------------------------------------------------------------------------


class Signer:
    """The existing macOS alloto-update-sign helper, invoked without custom crypto."""

    def __init__(self, binary: str, key_path: str) -> None:
        if platform.system() != "Darwin":
            refuse("signing_requires_macos", "update signing is supported only on macOS")
        candidate = Path(binary)
        if not candidate.is_absolute():
            resolved = shutil.which(binary)
            if resolved is None:
                refuse("signer_missing", "the alloto-update-sign helper was not found")
            candidate = Path(resolved)
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            refuse("signer_missing", "the alloto-update-sign helper is not an executable file")
        if not isinstance(key_path, str) or not key_path:
            refuse("signing_key_missing", "UPDATE_SIGNING_KEY must name the private key file")
        self._binary = str(candidate)
        self._key = key_path
        # Installed apps trust one key only. A release signed by any other would
        # leave them without updates, so nothing is published with it.
        self._run(["check-key", "--key", key_path])

    def _run(self, arguments: list[str]) -> None:
        try:
            completed = subprocess.run(
                [self._binary, *arguments],
                capture_output=True,
                check=False,
                timeout=300,
            )
        except (OSError, subprocess.SubprocessError) as error:
            raise PublishError(
                "sign_failed", f"the signing helper could not run: {error.__class__.__name__}"
            ) from None
        if completed.returncode != 0:
            raise PublishError("sign_failed", f"the signing helper exited {completed.returncode}")

    def sign_artifact(self, source: Path) -> str:
        with tempfile.TemporaryDirectory(prefix="alloto-publish-sign-") as directory:
            output = Path(directory) / "signature.txt"
            self._run(
                [
                    "sign-artifact",
                    "--key",
                    self._key,
                    "--artifact",
                    str(source),
                    "--out",
                    str(output),
                ]
            )
            try:
                text = output.read_text(encoding="ascii").strip()
            except (OSError, UnicodeError):
                refuse("sign_failed", "the signing helper did not produce a readable signature")
        decode_base64(text, "sign_failed", "the artifact signature", 64)
        return text

    def sign_catalog(self, payload: bytes) -> bytes:
        with tempfile.TemporaryDirectory(prefix="alloto-publish-sign-") as directory:
            payload_path = Path(directory) / "payload.json"
            output = Path(directory) / "latest.json"
            payload_path.write_bytes(payload)
            self._run(
                [
                    "sign-catalog",
                    "--key",
                    self._key,
                    "--payload",
                    str(payload_path),
                    "--out",
                    str(output),
                ]
            )
            try:
                envelope = output.read_bytes()
            except OSError:
                refuse("sign_failed", "the signing helper did not produce a readable envelope")
        signed_payload, _, _ = parse_envelope(envelope)
        if signed_payload != payload:
            refuse("sign_failed", "the signing helper signed different payload bytes")
        return envelope

    def verify_envelope(self, envelope: bytes) -> bytes:
        payload, signature, _ = parse_envelope(envelope)
        rebuilt = self.sign_catalog(payload)
        _, rebuilt_signature, _ = parse_envelope(rebuilt)
        if not hmac.compare_digest(rebuilt_signature, signature):
            refuse(
                "catalog_untrusted",
                "the existing latest.json was not signed by the configured update key",
            )
        return payload


# ---------------------------------------------------------------------------
# Public read-back
# ---------------------------------------------------------------------------


class PublicHTTP:
    def get(self, url: str, expected_size: int) -> tuple[int, str]:
        parts = urlsplit(url)
        if parts.scheme != "https" or parts.hostname != "dl.alloto.ai":
            refuse("public_verify_failed", "the public verification URL is not https://dl.alloto.ai")
        connection = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=300)
        try:
            path = parts.path + (f"?{parts.query}" if parts.query else "")
            connection.request(
                "GET",
                path,
                headers={"Host": parts.netloc, "User-Agent": USER_AGENT, "Accept": "*/*"},
            )
            response = connection.getresponse()
            if response.status != 200:
                refuse("public_verify_failed", f"the public artifact returned HTTP {response.status}")
            hasher = hashlib.sha256()
            total = 0
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > expected_size:
                    refuse("public_verify_failed", "the public artifact exceeds its staged size")
                hasher.update(chunk)
        except PublishError:
            raise
        except (OSError, ValueError, http.client.HTTPException) as error:
            raise PublishError(
                "public_verify_failed", f"the public artifact could not be read: {error.__class__.__name__}"
            ) from None
        finally:
            connection.close()
        return total, hasher.hexdigest()


# ---------------------------------------------------------------------------
# State readers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class DownloadsState:
    version: str
    body: bytes
    etag: str | None


@dataclass(frozen=True)
class LatestState:
    generation: int
    releases: list[Any]
    body: bytes
    etag: str | None


def read_downloads(r2: R2Client) -> DownloadsState | None:
    stored = r2.get_bytes(DOWNLOADS_KEY, 1024 * 1024)
    if stored is None or stored.body is None:
        return None
    document = strict_json_loads(stored.body, "downloads_invalid", "downloads.json")
    version = validate_downloads(document)
    return DownloadsState(version=version, body=stored.body, etag=stored.etag)


def read_latest(r2: R2Client, signer: Signer) -> LatestState | None:
    """Read latest.json only when a key is present to authenticate it."""
    stored = r2.get_bytes(LATEST_KEY, MAX_ENVELOPE_BYTES)
    if stored is None or stored.body is None:
        return None
    payload = signer.verify_envelope(stored.body)
    document = strict_json_loads(payload, "catalog_invalid", "the catalog payload")
    validate_payload(document)
    return LatestState(
        generation=document["generation"],
        releases=document["releases"],
        body=stored.body,
        etag=stored.etag,
    )


# ---------------------------------------------------------------------------
# Stage/reference consistency
# ---------------------------------------------------------------------------


def check_stage_against_downloads(state: DownloadsState | None, version: str, artifacts: Mapping[str, Artifact]) -> None:
    if state is None or state.version != version:
        return
    document = strict_json_loads(state.body, "downloads_invalid", "downloads.json")
    rows = {(row["os"], row["arch"]): row for row in document["downloads"]}
    for artifact in ordered_artifacts(artifacts):
        row = rows.get((artifact.os, artifact.arch))
        if row is None:
            refuse("downloads_conflict", "downloads.json does not list a staged target")
        if row["url"] != public_url(artifact.path):
            refuse("downloads_conflict", "downloads.json points at a different artifact URL")
        if row["size"] != artifact.size or row["sha256"] != artifact.sha256:
            refuse("downloads_conflict", "downloads.json disagrees with the staged artifact bytes")


def check_stage_against_latest(state: LatestState | None, version: str, artifacts: Mapping[str, Artifact]) -> None:
    if state is None:
        return
    for release in state.releases:
        if release["version"] != version:
            continue
        rows = {(row["os"], row["arch"]): row for row in release["artifacts"]}
        expected = {(artifact.os, artifact.arch) for artifact in artifacts.values()}
        if len(release["artifacts"]) != len(TARGETS) or set(rows) != expected:
            refuse("catalog_conflict", "latest.json does not describe exactly the staged four targets")
        for artifact in ordered_artifacts(artifacts):
            row = rows.get((artifact.os, artifact.arch))
            if row is None:
                refuse("catalog_conflict", "latest.json does not list a staged target")
            if (
                row["path"] != artifact.path
                or row["size"] != artifact.size
                or row["sha256"] != artifact.sha256
                or row["minimum_os"] != MINIMUM_OS[artifact.os]
            ):
                refuse("catalog_conflict", "latest.json disagrees with the staged artifact bytes")


def verify_release_assets(
    release: Mapping[str, Any],
    artifacts: Mapping[str, Artifact],
    github: GitHubClient,
) -> list[Artifact]:
    """Verify every existing asset; return the staged artifacts that are missing."""
    assets = release.get("assets")
    if not isinstance(assets, list):
        refuse("gh_asset_conflict", "the GitHub release has no asset array")
    by_name: dict[str, Mapping[str, Any]] = {}
    for asset in assets:
        if not isinstance(asset, Mapping):
            refuse("gh_asset_conflict", "the GitHub release has a malformed asset")
        name = asset.get("name")
        if not isinstance(name, str) or name in by_name:
            refuse("gh_asset_conflict", "the GitHub release has a duplicate or unnamed asset")
        by_name[name] = asset
    staged_names = {artifact.name for artifact in artifacts.values()}
    extras = sorted(set(by_name) - staged_names)
    if extras:
        refuse("gh_asset_conflict", "the GitHub release has assets outside the staged four")

    missing: list[Artifact] = []
    for artifact in ordered_artifacts(artifacts):
        asset = by_name.get(artifact.name)
        if asset is None:
            missing.append(artifact)
            continue
        if asset.get("state") not in (None, "uploaded"):
            refuse("gh_asset_conflict", "a GitHub asset is not in the uploaded state")
        if asset.get("size") != artifact.size:
            refuse("gh_asset_conflict", "a GitHub asset size disagrees with the staged bytes")
        digest = asset.get("digest")
        if digest is None:
            actual_size, actual_sha = github.hash_asset(asset)
            if actual_size != artifact.size or actual_sha != artifact.sha256:
                refuse("gh_asset_conflict", "a GitHub asset digest disagrees with the staged bytes")
        else:
            if not isinstance(digest, str) or not digest.startswith("sha256:"):
                refuse("gh_asset_conflict", "a GitHub asset digest is malformed")
            if digest[7:] != artifact.sha256:
                refuse("gh_asset_conflict", "a GitHub asset digest disagrees with the staged bytes")
    return missing


# ---------------------------------------------------------------------------
# Release planning and publication
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    stage: Path
    tag: str
    commit: str


@dataclass(frozen=True)
class GitHubPlan:
    create: bool
    release_id: int | None
    missing: tuple[Artifact, ...]


def _rehearsal_module() -> Any:
    path = Path(__file__).resolve().parent / "rehearse-release.py"
    spec = importlib.util.spec_from_file_location("alloto_release_rehearsal", path)
    if spec is None or spec.loader is None:
        refuse("downloads_generator", "the #116 downloads generator is not available")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if module.DOWNLOADS_SCHEMA != DOWNLOADS_SCHEMA or module.NOTES_TAG_PREFIX != NOTES_PREFIX:
        refuse("downloads_generator", "the #116 downloads generator contract changed")
    return module


def build_downloads(version: str, published_at: str, artifacts: Mapping[str, Artifact]) -> bytes:
    module = _rehearsal_module()
    files = {
        artifact.target: (artifact.path, artifact.source)
        for artifact in artifacts.values()
    }
    try:
        document = module.downloads_manifest(version, published_at, files)
    except (OSError, ValueError) as error:
        refuse("downloads_generator", f"the #116 downloads generator refused the staged bytes: {error}")
    for row, artifact in zip(document["downloads"], ordered_artifacts(artifacts)):
        if (
            row["os"] != artifact.os
            or row["arch"] != artifact.arch
            or row["url"] != public_url(artifact.path)
            or row["size"] != artifact.size
            or row["sha256"] != artifact.sha256
        ):
            refuse("stage_changed", "the staged bytes changed while the download manifest was built")
    return module.downloads_bytes(document)


def build_release_entry(version: str, artifacts: Mapping[str, Artifact], signer: Signer) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for artifact in ordered_artifacts(artifacts):
        signature = signer.sign_artifact(artifact.source)
        size, digest = sha256_file(artifact.source)
        if size != artifact.size or digest != artifact.sha256:
            refuse("stage_changed", "a staged artifact changed while it was being signed")
        rows.append(
            {
                "os": artifact.os,
                "arch": artifact.arch,
                "minimum_os": dict(MINIMUM_OS[artifact.os]),
                "path": artifact.path,
                "size": artifact.size,
                "sha256": artifact.sha256,
                "signature": signature,
            }
        )
    return {"version": version, "artifacts": rows}


def build_payload(releases: list[Any], generation: int, entry: dict[str, Any]) -> bytes:
    payload = {
        "schema": CATALOG_SCHEMA,
        "generation": generation,
        "releases": [*releases, entry],
    }
    validate_payload(payload)
    encoded = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    if len(encoded) > MAX_PAYLOAD_BYTES:
        refuse("catalog_invalid", "the catalog payload exceeds the 512 KiB wire limit")
    return encoded


def plan_latest(
    latest: LatestState | None,
    version: str,
    artifacts: Mapping[str, Artifact],
    signer: Signer,
) -> bytes:
    if latest is not None:
        for release in latest.releases:
            if release["version"] == version:
                # Same content retry: reuse the exact authenticated envelope.
                return latest.body
    entry = build_release_entry(version, artifacts, signer)
    generation = 1 if latest is None else latest.generation + 1
    payload = build_payload([] if latest is None else latest.releases, generation, entry)
    return signer.sign_catalog(payload)


def verify_existing_immutable(r2: R2Client, artifact: Artifact) -> bool:
    key = f"desktop/{artifact.path}"
    existing = r2.head(key)
    if existing is None:
        return False
    if existing.size != artifact.size:
        refuse("artifact_conflict", f"the R2 object for {artifact.name} has a different size")
    actual = r2.hash_object(key, artifact.size)
    if actual != (artifact.size, artifact.sha256):
        refuse("artifact_conflict", f"the R2 object for {artifact.name} has different bytes")
    return True


def ensure_immutable(r2: R2Client, artifact: Artifact, already_verified: bool) -> str:
    if already_verified:
        return "skipped"
    key = f"desktop/{artifact.path}"
    try:
        r2.put_file(
            key,
            artifact.source,
            artifact.size,
            artifact.sha256,
            content_type="application/octet-stream",
            cache_control=CACHE_IMMUTABLE,
            if_none_match=True,
        )
    except R2Conflict:
        if verify_existing_immutable(r2, artifact):
            return "skipped"
        refuse("artifact_conflict", f"the R2 object for {artifact.name} is still missing after a conflict")

    verified = r2.head(key)
    if verified is None:
        refuse("artifact_conflict", f"the R2 object for {artifact.name} is missing after upload")
    if verified.size != artifact.size:
        refuse("artifact_conflict", f"the R2 object for {artifact.name} has a different size after upload")
    if verified.cache_control != CACHE_IMMUTABLE:
        refuse("artifact_conflict", f"the R2 object for {artifact.name} did not keep the immutable cache policy")
    actual = r2.hash_object(key, artifact.size)
    if actual != (artifact.size, artifact.sha256):
        refuse("artifact_conflict", f"the R2 object for {artifact.name} has different bytes after upload")
    return "written"


def require_remote_tag(github: GitHubClient, tag: str, commit: str) -> str:
    peeled = github.get_tag_commit(tag)
    if peeled is None:
        refuse("gh_tag_missing", "the remote release tag is missing; refusing to recreate it implicitly")
    if peeled.lower() != commit:
        refuse("gh_tag_conflict", "the remote release tag does not point at the reviewed commit")
    return peeled


def check_newest_stable(github: GitHubClient, version: str, when: str) -> None:
    highest: tuple[int, int, int] | None = None
    for item in github.list_stable_releases():
        tag = item.get("tag_name")
        if isinstance(tag, str) and TAG_VERSION.fullmatch(tag):
            parts = version_parts(tag[1:], "version_mismatch", "a GitHub release")
            if highest is None or parts > highest:
                highest = parts
    target = version_parts(version, "version_mismatch", "the release tag version")
    if highest is not None and target < highest:
        refuse("release_superseded", f"a newer stable GitHub release exists {when}")


def recheck_authority(github: GitHubClient, tag: str, commit: str, version: str, when: str) -> None:
    # Refresh the stable list first, then make the exact tag the final gate
    # immediately before the write it protects.
    check_newest_stable(github, version, when)
    require_remote_tag(github, tag, commit)


def require_published_release(github: GitHubClient, release_id: Any, tag: str) -> Mapping[str, Any]:
    release = github.get_release_by_id(release_id)
    if release is None or release.get("id") != release_id:
        refuse("gh_release_missing", "the published GitHub release disappeared")
    if release.get("tag_name") != tag:
        refuse("gh_release_mismatch", "the GitHub release tag does not match")
    if release.get("draft") is not False or release.get("prerelease") is not False:
        refuse("gh_release_mismatch", "the GitHub release is not the published stable release")
    return release


def execute_github(
    github: GitHubClient,
    plan: GitHubPlan,
    tag: str,
    commit: str,
    version: str,
    artifacts: Mapping[str, Artifact],
) -> tuple[str, str, int]:
    if plan.create:
        recheck_authority(github, tag, commit, version, "before draft creation")
        release = github.create_draft_release(tag, commit)
        release_id = release.get("id")
    else:
        recheck_authority(github, tag, commit, version, "before release asset upload")
        release_id = plan.release_id
        release = github.get_release_by_id(release_id)
    if release is None or not is_integer(release_id) or release_id < 1:
        refuse("gh_release_missing", "the GitHub release disappeared during publication")
    if release.get("tag_name") != tag:
        refuse("gh_release_mismatch", "the GitHub release tag does not match")
    for artifact in plan.missing:
        github.upload_asset(release_id, artifact.name, artifact.source)

    release = github.get_release_by_id(release_id)
    if release is None or release.get("id") != release_id:
        refuse("gh_release_missing", "the GitHub release disappeared during publication")
    missing = verify_release_assets(release, artifacts, github)
    if missing:
        refuse("gh_asset_conflict", "GitHub still has not verified every staged asset")

    if release.get("draft") is True:
        recheck_authority(github, tag, commit, version, "before release promotion")
        current = github.get_release_by_id(release_id)
        if current is None or current.get("id") != release_id or current.get("tag_name") != tag:
            refuse("gh_release_missing", "the GitHub release disappeared before promotion")
        if current.get("draft") is True:
            github.publish_release(release_id)
            current = github.get_release_by_id(release_id)
        if current is None or current.get("draft") is not False or current.get("id") != release_id:
            refuse("gh_publish_failed", "the GitHub release is still a draft after publishing")
        release = current
    if release.get("prerelease") is not False:
        refuse("gh_asset_conflict", "the GitHub release is not a stable release")
    if release.get("tag_name") != tag:
        refuse("gh_release_mismatch", "the GitHub release tag does not match")
    published_at = normalize_published_at(release.get("published_at"))
    if release.get("html_url") != notes_url(tag):
        refuse("gh_asset_conflict", "the GitHub release notes URL does not match the tag")
    return published_at, notes_url(tag), release_id


def put_root_manifest(
    r2: R2Client,
    key: str,
    body: bytes,
    *,
    code: str,
    expected_generation: int | None = None,
    existing_generation: int | None = None,
    if_match: str | None,
    create_only: bool,
) -> bool:
    if create_only:
        try:
            r2.put_bytes(
                key,
                body,
                content_type="application/json",
                cache_control=CACHE_ROOT,
                if_none_match=True,
            )
        except R2Conflict:
            refuse(code, "another writer created the root manifest first")
    else:
        if if_match is None:
            refuse(code, "the root manifest has no ETag for a conditional update")
        try:
            r2.put_bytes(
                key,
                body,
                content_type="application/json",
                cache_control=CACHE_ROOT,
                if_match=if_match,
            )
        except R2Conflict:
            refuse(code, "another writer changed the root manifest")
    current = r2.get_bytes(key, max(len(body) * 2, MAX_ENVELOPE_BYTES))
    if current is None or current.body != body:
        refuse(code, "the root manifest did not read back as written")
    if current.cache_control != CACHE_ROOT:
        refuse(code, "the root manifest did not keep the 300-second cache policy")
    if expected_generation is not None and existing_generation is not None:
        if expected_generation <= existing_generation:
            refuse(code, "the root manifest generation did not advance")
    return True


def publish(
    config: Config,
    github: GitHubClient,
    r2: R2Client,
    public_http: PublicHTTP,
    signer: Signer | None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Run the whole publication. All clients are injected so tests never go live."""
    env = os.environ if env is None else env
    version = parse_tag(config.tag)
    validate_commit(config.commit)
    check_event_environment(env, config.tag, config.commit)
    artifacts = load_stage(config.stage, version)

    with publish_lock(f"{REPOSITORY}:{config.tag}"):
        return _publish_locked(config, version, artifacts, github, r2, public_http, signer)


def _required_env(env: Mapping[str, str], name: str, code: str) -> str:
    value = env.get(name)
    if not isinstance(value, str) or not value:
        refuse(code, f"{name} is required for a tag-push release")
    return value


def check_event_environment(env: Mapping[str, str], tag: str, commit: str) -> None:
    if _required_env(env, "GITHUB_REPOSITORY", "repository_missing") != REPOSITORY:
        refuse("repository_mismatch", f"this publisher only publishes {REPOSITORY}")
    if _required_env(env, "GITHUB_EVENT_NAME", "event_name_missing") != "push":
        refuse("event_name_mismatch", "the release must be triggered by a tag push")
    if _required_env(env, "GITHUB_REF", "event_ref_missing") != f"refs/tags/{tag}":
        refuse("event_ref_mismatch", "GITHUB_REF is not the exact release tag")
    if _required_env(env, "GITHUB_REF_NAME", "event_ref_name_missing") != tag:
        refuse("event_ref_name_mismatch", "GITHUB_REF_NAME is not the exact release tag")
    if _required_env(env, "GITHUB_SHA", "event_sha_missing").lower() != commit:
        refuse("event_sha_mismatch", "GITHUB_SHA is not the reviewed commit")


def _publish_locked(
    config: Config,
    version: str,
    artifacts: Mapping[str, Artifact],
    github: GitHubClient,
    r2: R2Client,
    public_http: PublicHTTP,
    signer: Signer | None,
) -> dict[str, Any]:
    target_parts = version_parts(version, "version_mismatch", "the release tag version")

    # Read every published-stable and immutable reference before any write.
    github_releases = github.list_stable_releases()
    require_remote_tag(github, config.tag, config.commit)
    release = github.find_release_by_tag(config.tag)
    github_plan = _plan_github(release, config.tag, artifacts, github)
    # Without a signing key latest.json is not authenticated, so it is neither
    # read nor trusted for the unsigned website path.
    latest = None if signer is None else read_latest(r2, signer)
    downloads = read_downloads(r2)

    check_stage_against_latest(latest, version, artifacts)
    check_stage_against_downloads(downloads, version, artifacts)

    known: list[tuple[int, int, int]] = []
    for item in github_releases:
        tag = item.get("tag_name")
        if isinstance(tag, str) and TAG_VERSION.fullmatch(tag):
            known.append(version_parts(tag[1:], "version_mismatch", "a GitHub release"))
    if latest is not None:
        for item in latest.releases:
            known.append(version_parts(item["version"], "catalog_invalid", "a catalog release"))
    if downloads is not None:
        known.append(version_parts(downloads.version, "downloads_invalid", "downloads.json"))
    highest = max(known) if known else None
    if highest is not None and target_parts < highest:
        refuse("obsolete_release", f"release {version} is older than the highest published stable release")
    equal_resume = highest is not None and target_parts == highest

    if equal_resume:
        if release is None or release.get("draft") is True:
            refuse(
                "state_inconsistent",
                "the target is already the highest stable release but GitHub does not have it published",
            )
        if downloads is not None and downloads.version == version:
            provisional = build_downloads(version, normalize_published_at(release.get("published_at")), artifacts)
            if provisional != downloads.body:
                refuse("downloads_conflict", "downloads.json already differs for this release")
        if latest is not None and any(item["version"] == version for item in latest.releases):
            if release.get("published_at") is None:
                refuse("published_at_invalid", "GitHub did not return a release publication time")
        if latest is not None and latest.generation < 1:
            refuse("catalog_invalid", "the authenticated catalog generation is invalid")

    latest_body = None
    if signer is not None:
        latest_body = plan_latest(latest, version, artifacts, signer)

    recheck_authority(github, config.tag, config.commit, version, "before immutable upload")

    # Inspect and hash every existing immutable object before the first
    # versioned write, so a conflict anywhere refuses without a partial upload.
    already_verified = {
        artifact.target: verify_existing_immutable(r2, artifact)
        for artifact in ordered_artifacts(artifacts)
    }

    # Immutable R2 versioned objects. Existing bytes are never replaced.
    immutable_results: dict[str, str] = {}
    for artifact in ordered_artifacts(artifacts):
        immutable_results[artifact.target] = ensure_immutable(
            r2, artifact, already_verified[artifact.target]
        )

    # Every public URL must serve the exact staged bytes before either manifest.
    for artifact in ordered_artifacts(artifacts):
        size, digest = public_http.get(public_url(artifact.path), artifact.size)
        if size != artifact.size or digest != artifact.sha256:
            refuse("public_verify_failed", f"the public artifact {artifact.name} does not match the staged bytes")

    published_at, _, release_id = execute_github(
        github, github_plan, config.tag, config.commit, version, artifacts
    )

    # downloads.json: generated by #116, published only after all four public URLs verify.
    downloads_body = build_downloads(version, published_at, artifacts)
    downloads_result = "unchanged"
    if downloads is not None and downloads.body == downloads_body:
        downloads_result = "unchanged"
    elif downloads is not None and downloads.version == version:
        refuse("downloads_conflict", "downloads.json already differs for this release")
    else:
        recheck_authority(github, config.tag, config.commit, version, "before downloads.json")
        require_published_release(github, release_id, config.tag)
        put_root_manifest(
            r2,
            DOWNLOADS_KEY,
            downloads_body,
            code="downloads_conflict",
            if_match=None if downloads is None else downloads.etag,
            create_only=downloads is None,
        )
        downloads_result = "written"

    # latest.json is optional and always the last write.
    latest_result = "untouched"
    if signer is not None:
        assert latest_body is not None
        if latest is not None and latest.body == latest_body:
            latest_result = "unchanged"
        else:
            desired_generation = None
            existing_generation = None
            if latest is not None:
                payload = strict_json_loads(
                    signer.verify_envelope(latest_body), "catalog_invalid", "the planned catalog payload"
                )
                validate_payload(payload)
                desired_generation = payload["generation"]
                existing_generation = latest.generation
                if desired_generation <= existing_generation:
                    refuse("latest_conflict", "the planned catalog generation did not advance")
            recheck_authority(github, config.tag, config.commit, version, "before latest.json")
            require_published_release(github, release_id, config.tag)
            put_root_manifest(
                r2,
                LATEST_KEY,
                latest_body,
                code="latest_conflict",
                expected_generation=desired_generation,
                existing_generation=existing_generation,
                if_match=None if latest is None else latest.etag,
                create_only=latest is None,
            )
            latest_result = "written"

    return {
        "version": version,
        "tag": config.tag,
        "artifacts": len(artifacts),
        "immutable": immutable_results,
        "downloads": downloads_result,
        "latest": latest_result,
        "published_at": published_at,
    }


def _plan_github(
    release: Mapping[str, Any] | None,
    tag: str,
    artifacts: Mapping[str, Artifact],
    github: GitHubClient,
) -> GitHubPlan:
    if release is None:
        return GitHubPlan(create=True, release_id=None, missing=tuple(ordered_artifacts(artifacts)))
    if release.get("tag_name") != tag:
        refuse("gh_asset_conflict", "the GitHub release tag does not match")
    if release.get("prerelease") is not False:
        refuse("gh_asset_conflict", "the GitHub release is not a stable release")
    release_id = release.get("id")
    if not is_integer(release_id) or release_id < 1:
        refuse("gh_release_mismatch", "the GitHub release id is malformed")
    missing = verify_release_assets(release, artifacts, github)
    if release.get("draft") is True:
        return GitHubPlan(create=False, release_id=release_id, missing=tuple(missing))
    if release.get("published_at") is None:
        refuse("published_at_invalid", "the published GitHub release has no publication time")
    return GitHubPlan(create=False, release_id=release_id, missing=tuple(missing))


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--stage", required=True, help="root containing desktop/v<version>/...")
    parser.add_argument("--tag", required=True, help="release tag, exactly v<stable-semver>")
    parser.add_argument("--commit", required=True, help="full lowercase 40- or 64-hex commit SHA")
    parser.add_argument("--signer", help="existing alloto-update-sign binary (required with UPDATE_SIGNING_KEY)")
    args = parser.parse_args(argv)

    env = os.environ
    try:
        config = Config(stage=Path(args.stage), tag=args.tag, commit=args.commit)
        key_path = env.get("UPDATE_SIGNING_KEY") or None
        signer = None
        if key_path is not None:
            binary = args.signer or shutil.which("alloto-update-sign")
            if not binary:
                refuse("signer_missing", "pass --signer or put alloto-update-sign on PATH")
            signer = Signer(binary, key_path)
        summary = publish(
            config,
            GitHubClient.from_env(env),
            R2Client.from_env(env),
            PublicHTTP(),
            signer,
            env,
        )
    except PublishError as error:
        print(f"FAIL  {error.code}: {error}")
        print("PUBLISH refused; no manifest was moved backwards and no secret was printed")
        return 1

    print(f"PASS  {summary['tag']} published with 4 immutable artifacts")
    print(f"PASS  public artifacts verified before downloads.json ({summary['downloads']})")
    print(f"PASS  GitHub release verified and published once")
    if summary["latest"] == "untouched":
        print("ok    UPDATE_SIGNING_KEY is absent; latest.json was left untouched")
    else:
        print(f"ok    latest.json was the last write ({summary['latest']})")
    print(f"ok    nothing else was created, tagged, dispatched, or signed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
