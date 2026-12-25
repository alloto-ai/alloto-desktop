#!/usr/bin/env python3
"""Non-signing staging and artifact-selection helper for desktop-release.yml.

This tool never signs, notarizes, publishes, uploads, or reads a signing or
publishing credential. It only uses the workflow's read-only GitHub token to
prove the same-run producer job and artifact, download that exact artifact ID
over an authenticated same-origin request, verify its SHA-256 and size against
the API digest before safe extraction, and:

* find the one fresh ``target/packager/<platform>-*`` attempt produced by the
  existing packaging scripts,
* packs/extracts one prepared macOS source slice with modes preserved,
* records the exact producer run/attempt and bytes for a Windows installer and
  proves the bundled ``alloto-desktop.exe`` architecture from the installer
  bytes with 7-Zip (the NSIS launcher itself is the expected i386 stub),
* selects the highest successful producer attempt for each target from the
  artifacts of the *same* workflow run (the consumer's own
  ``GITHUB_RUN_ATTEMPT`` is deliberately not used), preserving earlier-attempt
  reuse when a higher attempt's job failed,
* assembles the two macOS source directories for the sibling single-version
  sealer and verifies their recorded source manifests,
* verifies the sealed installers and Windows installers, then builds the
  four-installer stage consumed by the sibling publisher,
* verifies that stage before the publish job reads any secret,
* builds one unsigned ARM DMG companion from the same verified app, records its
  exact bytes, and stages it with the same-attempt Intel-built ARM source slice
  for the manual hosted `macos-15` window smoke, and
* writes the offline #116 rehearsal plan for a manual run.

The macOS source manifests are produced by the sibling
``prepare-source.py --single-version``; this helper does not invent them.
The sibling ``seal.py --single-version`` remains the only signer.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath
from typing import Any

REPOSITORY = "alloto-ai/alloto-desktop"
STABLE_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
RUN_MARKER = re.compile(r"^[1-9][0-9]*$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
TAG_REF = re.compile(r"^refs/tags/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")

SINGLE_SCHEMA = "alloto-macos-signing-source-single/v1"
SINGLE_KIND = "alloto-macos-signing-source-single"
SEALED_SCHEMA = "alloto-macos-signing-sealed-single/v1"
SEALED_KIND = "alloto-macos-signing-sealed-single"
SLICE_SCHEMA = "alloto-desktop-source-slice/v1"
SLICE_KIND = "alloto-desktop-source-slice"
WINDOWS_SCHEMA = "alloto-desktop-windows-input/v1"
WINDOWS_KIND = "alloto-desktop-windows-input"
STAGE_SCHEMA = "alloto-desktop-release-stage/v1"
STAGE_KIND = "alloto-desktop-release-stage"
SELECTION_SCHEMA = "alloto-desktop-release-selection/v1"
SELECTION_KIND = "alloto-desktop-release-selection"
REHEARSAL_DMG_SCHEMA = "alloto-desktop-rehearsal-dmg/v1"
REHEARSAL_DMG_KIND = "alloto-desktop-rehearsal-dmg"
ARM_REHEARSAL_ATTEMPT = "macos-arm-rehearsal"
ARM_REHEARSAL_ARCH = "arm64"
REHEARSAL_DMG_ARTIFACT = re.compile(
    r"^desktop-rehearsal-dmg-macos-aarch64-r([1-9][0-9]*)-a([1-9][0-9]*)$"
)
ARM_SOURCE_ARTIFACT = re.compile(
    r"^desktop-native-macos-aarch64-r([1-9][0-9]*)-a([1-9][0-9]*)$"
)

MACOS_TARGETS = {"macos-aarch64": ("aarch64", "arm64"), "macos-x86_64": ("x86_64", "x86_64")}
# The exact `native (macos-aarch64)` job is the only cross producer: its thin
# ARM app is built on the true X64 `macos-15-intel` host. The x86_64 target is
# native, and no arm64-to-x86_64 or other cross direction is accepted.
MACOS_ARM_CROSS_HOST = "x86_64"
WINDOWS_TARGETS = {"windows-x86_64": "x86_64", "windows-aarch64": "aarch64"}
PACKAGE_ARCH = {"x86_64": "x64", "aarch64": "arm64"}
TARGETS = (*MACOS_TARGETS, *WINDOWS_TARGETS)
APP_NAME = "Alloto.app"
MANIFEST_NAME = "source-manifest.json"
SLICE_ARCHIVE_NAME = "source-slice.tar"
EXECUTABLE_REL = "Alloto.app/Contents/MacOS/alloto-desktop"
APP_IDENTIFIER = "ai.alloto.desktop"
MAX_INSTALLER_BYTES = 128 * 1024 * 1024
MAX_REHEARSAL_DMG_BYTES = 256 * 1024 * 1024
MAX_ARTIFACT_ZIP_BYTES = 512 * 1024 * 1024
MAX_ARTIFACT_EXTRACT_BYTES = 640 * 1024 * 1024
MAX_ARTIFACT_MEMBERS = 4096
MAX_NSIS_EXTRACT_BYTES = 512 * 1024 * 1024
NSIS_EXTRACT_TIMEOUT = 300
API_ORIGIN = "https://api.github.com"
ARTIFACT_DIGEST = re.compile(r"^sha256:([0-9a-f]{64})$")
USER_AGENT = "alloto-desktop-release-inputs/1"
DITTO = "/usr/bin/ditto"
HDIUTIL = "/usr/bin/hdiutil"
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class InputError(ValueError):
    """A fail-closed staging or selection error."""


def fail(message: str) -> None:
    raise InputError(message)


def require_string(container: dict, key: str, label: str) -> str:
    value = container.get(key)
    if not isinstance(value, str) or not value:
        fail(f"{label}.{key} must be a non-empty string")
    return value


def require_digest(container: dict, key: str, label: str) -> str:
    value = require_string(container, key, label)
    if SHA256_RE.fullmatch(value) is None:
        fail(f"{label}.{key} must be 64 lowercase hexadecimal characters")
    return value


def require_size(container: dict, key: str, label: str) -> int:
    value = container.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        fail(f"{label}.{key} must be a positive byte count")
    return value


def require_mapping(value: Any, label: str) -> dict:
    if not isinstance(value, dict):
        fail(f"{label} must be a JSON object")
    return value


def require_run_marker(container: dict, key: str, label: str) -> str:
    value = require_string(container, key, label)
    if RUN_MARKER.fullmatch(value) is None:
        fail(f"{label}.{key} must be a numeric run identifier")
    return value


def stable_version(value: str) -> str:
    if STABLE_VERSION.fullmatch(value) is None:
        fail(f"version must be a stable ASCII SemVer, got {value!r}")
    return value


def validate_context(*, version: str, ref: str, sha: str, run_id: str, run_attempt: str) -> None:
    stable_version(version)
    if COMMIT_RE.fullmatch(sha) is None:
        fail("sha must be a full lowercase commit SHA")
    if RUN_MARKER.fullmatch(run_id) is None or RUN_MARKER.fullmatch(run_attempt) is None:
        fail("run id and attempt must be exact numeric identifiers")
    if ref == "refs/heads/main":
        return
    match = TAG_REF.fullmatch(ref)
    if match is None:
        fail("ref must be refs/heads/main or refs/tags/v<stable-semver>")
    if ".".join(match.groups()) != version:
        fail("the tag ref does not match the release version")


def sha256_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def tree_digest(root: Path) -> dict[str, Any]:
    entries: list[tuple[str, Path]] = []
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if stat.S_ISLNK(info.st_mode):
            fail(f"the app tree contains a symlink: {path}")
        if stat.S_ISREG(info.st_mode):
            entries.append((path.relative_to(root).as_posix(), path))
        elif not stat.S_ISDIR(info.st_mode):
            fail(f"the app tree contains a non-regular entry: {path}")
    entries.sort(key=lambda item: item[0])
    digest = hashlib.sha256()
    total = 0
    for relative, path in entries:
        size = path.stat().st_size
        total += size
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(sha256_file(path).encode("ascii"))
        digest.update(b"\n")
    return {"sha256": digest.hexdigest(), "bytes": total, "files": len(entries)}


def require_regular(path: Path, label: str) -> Path:
    try:
        info = path.lstat()
    except OSError:
        fail(f"{label} is missing: {path}")
    if not stat.S_ISREG(info.st_mode):
        fail(f"{label} is not a regular file: {path}")
    return path


def require_directory(path: Path, label: str) -> Path:
    try:
        info = path.lstat()
    except OSError:
        fail(f"{label} is missing: {path}")
    if not stat.S_ISDIR(info.st_mode) or stat.S_ISLNK(info.st_mode):
        fail(f"{label} is not a real directory: {path}")
    return path


def require_new(path: Path, label: str) -> Path:
    try:
        path.lstat()
    except FileNotFoundError:
        return path
    fail(f"{label} must not exist: {path}")


def read_json(path: Path, label: str) -> dict:
    path = require_regular(path, label)
    try:
        value = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as error:
        fail(f"{label} is not readable JSON: {error}")
    return require_mapping(value, label)


def write_json(path: Path, value: dict) -> None:
    require_new(path, "output manifest")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    payload = json.dumps(value, indent=2, sort_keys=True) + "\n"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        stream.write(payload)


JOB_NAMES = {
    # These are the workflow's exact job names. The macOS ARM target is still
    # `native (macos-aarch64)` even when that job runs on the Intel cross host.
    "macos-aarch64": "native (macos-aarch64)",
    "macos-x86_64": "native (macos-x86_64)",
    "windows-x86_64": "native (windows-x86_64)",
    "windows-aarch64": "native (windows-aarch64)",
    "stage": "seal, verify, and rehearse (macos-signing)",
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Leave redirects to the caller so credentials are rebuilt per hop."""

    def http_error_301(self, request, fp, code, msg, headers):
        return None

    http_error_302 = http_error_301
    http_error_303 = http_error_301
    http_error_307 = http_error_301
    http_error_308 = http_error_301


class GitHubActionsClient:
    """Read-only job/artifact identity proof for the same workflow run."""

    def __init__(self, token: str, repository: str = REPOSITORY,
                 api_url: str = "https://api.github.com") -> None:
        if not token:
            fail("GITHUB_TOKEN is required to prove producer job and artifact success")
        self._token = token
        self._repository = repository
        self._api_url = api_url.rstrip("/")
        if self._api_url != "https://api.github.com":
            fail("the producer proof only accepts the official GitHub API origin")

    def _get(self, path: str) -> dict:
        request = urllib.request.Request(
            f"{self._api_url}{path}",
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "User-Agent": "alloto-desktop-release-inputs/1",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read()
        except (OSError, urllib.error.HTTPError) as error:
            fail(f"GitHub API request failed for {path}: {error.__class__.__name__}")
        try:
            document = json.loads(data.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError):
            fail(f"GitHub API returned malformed JSON for {path}")
        return require_mapping(document, f"GitHub API {path}")

    def _pages(self, path: str, key: str) -> list[dict]:
        separator = "&" if "?" in path else "?"
        page = 1
        items: list[dict] = []
        while True:
            document = self._get(f"{path}{separator}per_page=100&page={page}")
            rows = document.get(key)
            if not isinstance(rows, list):
                fail(f"GitHub API {path} did not return a {key} list")
            items.extend(require_mapping(row, f"GitHub API {path} row") for row in rows)
            if len(rows) < 100:
                return items
            page += 1

    def prove_job(self, run_id: str, attempt: str, target: str) -> dict:
        expected = JOB_NAMES[target]
        jobs = self._pages(
            f"/repos/{self._repository}/actions/runs/{run_id}/attempts/{attempt}/jobs",
            "jobs",
        )
        matches = [job for job in jobs if job.get("name") == expected]
        if len(matches) != 1:
            fail(f"expected exactly one successful producer job {expected!r}")
        job = matches[0]
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            fail(f"producer job {expected!r} did not conclude successfully")
        job_id = job.get("id")
        if isinstance(job_id, bool) or not isinstance(job_id, int):
            fail(f"producer job {expected!r} has no numeric id")
        return {"id": job_id, "name": expected, "conclusion": "success"}

    def list_artifacts(self, run_id: str) -> list[dict]:
        if RUN_MARKER.fullmatch(run_id) is None:
            fail("run id must be an exact numeric identifier")
        rows = self._pages(
            f"/repos/{self._repository}/actions/runs/{run_id}/artifacts",
            "artifacts",
        )
        return rows

    def prove_artifact(self, run_id: str, name: str,
                       artifacts: list[dict] | None = None) -> dict:
        if artifacts is None:
            artifacts = self.list_artifacts(run_id)
        matches = [
            require_mapping(artifact, f"artifact {name!r} row")
            for artifact in artifacts
            if isinstance(artifact, dict) and artifact.get("name") == name
        ]
        if len(matches) != 1:
            fail(f"expected exactly one artifact named {name!r} in this run")
        artifact = matches[0]
        if artifact.get("expired") is True:
            fail(f"artifact {name!r} is expired")
        workflow_run = require_mapping(artifact.get("workflow_run"), "artifact workflow_run")
        if str(workflow_run.get("id")) != run_id:
            fail(f"artifact {name!r} is not from this workflow run")
        artifact_id = artifact.get("id")
        if isinstance(artifact_id, bool) or not isinstance(artifact_id, int):
            fail(f"artifact {name!r} has no numeric id")
        digest = artifact.get("digest")
        if digest is None:
            fail(f"artifact {name!r} has no digest; refusing an unauthenticated archive")
        if not isinstance(digest, str):
            fail(f"artifact {name!r} has a malformed digest")
        match = ARTIFACT_DIGEST.fullmatch(digest)
        if match is None:
            fail(f"artifact {name!r} does not have a sha256 archive digest")
        size = artifact.get("size_in_bytes")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
            fail(f"artifact {name!r} has a malformed size")
        if size > MAX_ARTIFACT_ZIP_BYTES:
            fail(f"artifact {name!r} archive exceeds the download bound")
        return {
            "id": artifact_id,
            "name": name,
            "digest": digest,
            "sha256": match.group(1),
            "size_in_bytes": size,
        }

    def _archive_request_headers(self, url: str) -> dict[str, str]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme != "https" or not parsed.hostname:
            fail("artifact downloads require an absolute https URL")
        if parsed.username is not None or parsed.password is not None:
            fail("artifact download URLs must not contain userinfo")
        if parsed.port not in (None, 443):
            fail("artifact download URLs must use the default https port")
        if parsed.hostname.lower() == "api.github.com":
            return {
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self._token}",
                "User-Agent": USER_AGENT,
                "X-GitHub-Api-Version": "2022-11-28",
            }
        return {
            "Accept": "application/octet-stream",
            "User-Agent": USER_AGENT,
        }

    def _open_archive(self, request: urllib.request.Request):
        opener = urllib.request.build_opener(_NoRedirectHandler())
        return opener.open(request, timeout=30)

    def download_artifact(self, artifact_id: int, destination: Path, *, size: int) -> None:
        if isinstance(artifact_id, bool) or not isinstance(artifact_id, int) or artifact_id < 1:
            fail("artifact id must be a positive integer")
        if isinstance(size, bool) or not isinstance(size, int) or size <= 0 or size > MAX_ARTIFACT_ZIP_BYTES:
            fail("artifact download size is out of bounds")
        destination = require_new(Path(destination), "artifact download")
        if destination.parent and not destination.parent.is_dir():
            fail(f"artifact download parent is not a directory: {destination.parent}")
        url = f"{self._api_url}/repos/{self._repository}/actions/artifacts/{artifact_id}/zip"
        headers = self._archive_request_headers(url)
        for hop in range(6):
            request = urllib.request.Request(url, headers=headers)
            try:
                response = self._open_archive(request)
            except urllib.error.HTTPError as error:
                code = error.code
                location = error.headers.get("Location") if error.headers is not None else None
                try:
                    error.close()
                except OSError:
                    pass
                if code in (301, 302, 303, 307, 308) and location:
                    if hop == 5:
                        fail("too many redirects while downloading the artifact archive")
                    url = urllib.parse.urljoin(url, location)
                    headers = self._archive_request_headers(url)
                    continue
                fail(f"artifact download failed with HTTP {code}")
            except (OSError, urllib.error.URLError) as error:
                fail(f"artifact download failed: {error.__class__.__name__}")
            try:
                status = getattr(response, "status", None)
                if status is None:
                    status = response.getcode()
                if status != 200:
                    fail(f"artifact download returned HTTP {status}")
                descriptor = os.open(
                    destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600
                )
                total = 0
                try:
                    with os.fdopen(descriptor, "wb") as stream:
                        while True:
                            chunk = response.read(1024 * 1024)
                            if not chunk:
                                break
                            total += len(chunk)
                            if total > size or total > MAX_ARTIFACT_ZIP_BYTES:
                                fail("artifact download exceeds its recorded size")
                            stream.write(chunk)
                except BaseException:
                    try:
                        destination.unlink()
                    except OSError:
                        pass
                    raise
                if total != size:
                    try:
                        destination.unlink()
                    except OSError:
                        pass
                    fail("artifact download size does not match the GitHub API")
                return
            finally:
                close = getattr(response, "close", None)
                if close is not None:
                    close()
        fail("artifact download did not finish")



def find_attempt(repo: Path, platform: str) -> Path:
    stage = require_directory(Path(repo) / "target" / "packager", "packaging stage root")
    candidates = sorted(
        path for path in stage.glob(f"{platform}-*")
        if path.is_dir() and not path.is_symlink()
    )
    if len(candidates) != 1:
        fail(
            f"expected exactly one {platform} packaging attempt under "
            f"{stage}, found {len(candidates)}"
        )
    attempt = require_directory(candidates[0], f"{platform} packaging attempt")
    require_directory(attempt / "out", f"{platform} packaging output")
    return attempt


def read_package_version(repo: Path, platform: str) -> str:
    try:
        import tomllib
    except ModuleNotFoundError as error:  # pragma: no cover - workflow uses 3.12
        fail(f"Python 3.11+ is required: {error}")
    manifest = require_regular(Path(repo) / "Cargo.toml", "Cargo.toml")
    config = require_regular(
        Path(repo) / "packaging" / platform / "Packager.toml",
        f"{platform} Packager.toml",
    )
    workspace = tomllib.loads(manifest.read_text(encoding="utf-8"))
    package = tomllib.loads(config.read_text(encoding="utf-8"))
    version = workspace.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str):
        fail("Cargo.toml has no [workspace.package].version")
    if package.get("version") != version:
        fail("Packager.toml version does not match [workspace.package].version")
    return version


def _member_info(root: Path, path: Path) -> tarfile.TarInfo:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        fail(f"the source slice contains a symlink: {path}")
    if stat.S_ISDIR(info.st_mode):
        kind = tarfile.DIRTYPE
    elif stat.S_ISREG(info.st_mode):
        kind = tarfile.REGTYPE
    else:
        fail(f"the source slice contains a non-regular entry: {path}")
    member = tarfile.TarInfo(path.relative_to(root).as_posix())
    member.type = kind
    member.mode = stat.S_IMODE(info.st_mode) & 0o777
    member.size = info.st_size if kind == tarfile.REGTYPE else 0
    member.mtime = 0
    member.uid = 0
    member.gid = 0
    member.uname = ""
    member.gname = ""
    return member


def pack_slice(root: Path, archive: Path) -> dict:
    root = require_directory(Path(root), "source slice")
    observed = {entry.name for entry in os.scandir(root)}
    if observed != {APP_NAME, MANIFEST_NAME}:
        fail(f"the source slice must contain exactly {sorted({APP_NAME, MANIFEST_NAME})!r}")
    manifest = read_json(root / MANIFEST_NAME, "source-manifest.json")
    archive = require_new(Path(archive), "source slice archive")
    if archive.parent and not archive.parent.is_dir():
        fail(f"the archive parent is not a directory: {archive.parent}")
    try:
        with tarfile.open(archive, "w") as tar:
            for path in sorted(root.rglob("*")):
                member = _member_info(root, path)
                if member.isreg():
                    with path.open("rb") as stream:
                        tar.addfile(member, stream)
                else:
                    tar.addfile(member)
        os.chmod(archive, 0o600)
    except BaseException:
        if archive.exists() and not archive.is_symlink():
            archive.unlink()
        raise
    return manifest


def _member_parts(member: tarfile.TarInfo) -> tuple[str, ...]:
    name = member.name
    if not name or "\x00" in name:
        fail("the source slice archive has an empty or malformed member")
    pure = PurePosixPath(name)
    if pure.is_absolute():
        fail(f"the source slice archive has an absolute member: {name!r}")
    parts = tuple(part for part in pure.parts if part != ".")
    if not parts or any(part in ("", "..") for part in parts):
        fail(f"the source slice archive escapes its destination: {name!r}")
    return parts


def unpack_slice(archive: Path, destination: Path) -> None:
    archive = require_regular(Path(archive), "source slice archive")
    destination = require_new(Path(destination), "source slice destination")
    if archive.stat().st_size <= 0:
        fail("the source slice archive is empty")
    members: list[tuple[tuple[str, ...], tarfile.TarInfo]] = []
    seen: set[tuple[str, ...]] = set()
    with tarfile.open(archive, "r:*") as tar:
        for member in tar:
            if member.issym() or member.islnk() or member.isdev() or member.isfifo():
                fail(f"the source slice archive contains a link or special member: {member.name!r}")
            if not (member.isdir() or member.isreg()):
                fail(f"the source slice archive contains an unsupported member: {member.name!r}")
            if member.mode & 0o7000:
                fail(f"the source slice archive has setuid/setgid/sticky mode: {member.name!r}")
            parts = _member_parts(member)
            if parts[0] not in (APP_NAME, MANIFEST_NAME):
                fail(f"the source slice archive has an unexpected top-level member: {member.name!r}")
            if parts in seen:
                fail(f"the source slice archive has a duplicate member: {member.name!r}")
            seen.add(parts)
            if member.isreg() and member.size <= 0 and parts[-3:] == (
                "Contents", "MacOS", "alloto-desktop"
            ):
                fail("the source slice executable is empty")
            members.append((parts, member))
    if not members:
        fail("the source slice archive is empty")
    destination.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        for parts, member in sorted(members, key=lambda item: (len(item[0]), item[0])):
            target = destination.joinpath(*parts)
            if member.isdir():
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                target.chmod(member.mode)
        with tarfile.open(archive, "r:*") as tar:
            for parts, member in members:
                if not member.isreg():
                    continue
                target = destination.joinpath(*parts)
                target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                source = tar.extractfile(member)
                if source is None:
                    fail(f"the source slice member has no data: {member.name!r}")
                descriptor = os.open(
                    target,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW,
                    member.mode,
                )
                with os.fdopen(descriptor, "wb") as stream:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        stream.write(chunk)
                target.chmod(member.mode)
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise
    if {entry.name for entry in os.scandir(destination)} != {APP_NAME, MANIFEST_NAME}:
        fail("the extracted source slice has an unexpected top-level layout")
    require_directory(destination / APP_NAME, "extracted Alloto.app")
    require_regular(destination / MANIFEST_NAME, "extracted source-manifest.json")


def macho_arch(path: Path) -> str:
    data = path.read_bytes()[:8]
    if len(data) < 8:
        fail(f"the app executable is too short: {path}")
    magic_le = struct.unpack("<I", data[:4])[0]
    if magic_le in (0xCAFEBABE, 0xCAFEBABF):
        fail("the app executable is a fat Mach-O; one thin native target is required")
    if magic_le == 0xFEEDFACF:
        cpu = struct.unpack("<I", data[4:8])[0]
    else:
        magic_be = struct.unpack(">I", data[:4])[0]
        if magic_be != 0xFEEDFACF:
            fail("the app executable is not a 64-bit Mach-O")
        cpu = struct.unpack(">I", data[4:8])[0]
    if cpu == 0x0100000C:
        return "arm64"
    if cpu == 0x01000007:
        return "x86_64"
    fail(f"the app executable has an unexpected Mach-O CPU type: {cpu:#x}")


def verify_mac_app(app: Path, expected_arch: str, version: str) -> dict:
    app = require_directory(Path(app), "Alloto.app")
    contents = require_directory(app / "Contents", "Alloto.app Contents")
    macos = require_directory(contents / "MacOS", "Alloto.app MacOS")
    executable = require_regular(macos / "alloto-desktop", "Alloto.app executable")
    if not os.access(executable, os.X_OK) or executable.stat().st_size <= 0:
        fail("the app executable is empty or not owner-executable")
    observed = macho_arch(executable)
    if observed != expected_arch:
        fail(f"the app executable is {observed}, expected {expected_arch}")
    try:
        with (contents / "Info.plist").open("rb") as stream:
            info = plistlib.load(stream)
    except (OSError, plistlib.InvalidFileException) as error:
        fail(f"the app Info.plist is unreadable: {error}")
    if info.get("CFBundleIdentifier") != APP_IDENTIFIER:
        fail(f"the app CFBundleIdentifier is not {APP_IDENTIFIER!r}")
    if info.get("CFBundleExecutable") != "alloto-desktop":
        fail("the app CFBundleExecutable is not 'alloto-desktop'")
    if info.get("CFBundleShortVersionString") != version:
        fail("the app CFBundleShortVersionString does not match the release version")
    tree = tree_digest(app)
    return {
        "bundle_identifier": APP_IDENTIFIER,
        "executable": EXECUTABLE_REL,
        "architectures": observed,
        "executable_sha256": sha256_file(executable),
        "executable_bytes": executable.stat().st_size,
        "tree_sha256": tree["sha256"],
        "tree_bytes": tree["bytes"],
    }


def validate_macos_producer(producer: dict, *, arch: str, label: str) -> dict:
    """Accept a native producer or only the exact Intel-to-ARM cross producer."""
    producer = require_mapping(producer, label)
    if set(producer) != {"hosted", "native", "arch"}:
        fail(f"the {label} record has unexpected fields")
    if producer.get("hosted") is not True:
        fail(f"the {label} does not prove a hosted producer")
    producer_arch = require_string(producer, "arch", label)
    if producer_arch not in ("arm64", "x86_64"):
        fail(f"the {label} architecture is not a known macOS architecture")
    native = producer.get("native")
    if native is True:
        if producer_arch != arch:
            fail(f"the {label} native architecture does not match this target")
    elif native is False:
        if not (arch == "arm64" and producer_arch == MACOS_ARM_CROSS_HOST):
            fail(f"the {label} is not the permitted Intel-to-ARM cross build")
    else:
        fail(f"the {label} must record native true or false")
    return producer


def validate_source_manifest(data: dict, app_root: Path, *, version: str, ref: str,
                             sha: str, signing_arch: str, origin_main: str) -> dict:
    data = require_mapping(data, "single source manifest")
    if data.get("schema") != SINGLE_SCHEMA or data.get("kind") != SINGLE_KIND:
        fail("the source manifest is not alloto-macos-signing-source-single/v1")
    if data.get("regular") is not True or data.get("test_endpoint") is not False:
        fail("the source manifest is not a regular, non-test-endpoint build")
    if require_string(data, "repository", "single source") != REPOSITORY:
        fail(f"the source manifest repository is not {REPOSITORY!r}")
    if require_string(data, "ref", "single source") != ref:
        fail("the source manifest ref does not match this dispatch")
    if require_string(data, "sha", "single source") != sha:
        fail("the source manifest commit does not match this dispatch")
    if require_string(data, "version", "single source") != version:
        fail("the source manifest version does not match this release")
    if require_string(data, "arch", "single source") != signing_arch:
        fail("the source manifest architecture does not match this target")
    run = require_mapping(data.get("run"), "single source run")
    if require_run_marker(run, "id", "single source run") == "":
        fail("unreachable")
    require_run_marker(run, "attempt", "single source run")
    if require_string(run, "arch", "single source run") != signing_arch:
        fail("the source manifest run architecture does not match this target")
    producer = validate_macos_producer(data.get("producer"), arch=signing_arch,
                                       label="single source producer")
    build = require_mapping(data.get("build"), "single source build")
    if set(build) != {"origin_main", "secret_free"}:
        fail("the source manifest build record has unexpected fields")
    if build.get("secret_free") is not True:
        fail("the source manifest does not prove a secret-free build")
    origin = require_string(build, "origin_main", "single source build")
    if COMMIT_RE.fullmatch(origin) is None:
        fail("source manifest build.origin_main is not a commit SHA")
    if origin != origin_main:
        fail("the source manifest origin_main does not match this release commit")
    app = require_mapping(data.get("app"), "single source app")
    expected_files = verify_mac_app(app_root, signing_arch, version)
    for key, value in expected_files.items():
        if app.get(key) != value:
            fail(f"the source manifest app.{key} does not match the produced app")
    if set(app) != set(expected_files):
        fail("the source manifest app record has unexpected fields")
    return data


def pe_machine(path: Path, *, label: str = "PE executable") -> str:
    path = require_regular(path, label)
    size = path.stat().st_size
    if size <= 0 or size > MAX_INSTALLER_BYTES:
        fail(f"the {label} size is out of bounds: {size}")
    with path.open("rb") as stream:
        header = stream.read(0x40)
        if len(header) < 0x40 or header[:2] != b"MZ":
            fail(f"the {label} is not an MZ executable")
        offset = struct.unpack("<I", header[0x3C:0x40])[0]
        if offset < 0x40 or offset > 1024 * 1024:
            fail(f"the {label} PE header offset is out of bounds")
        stream.seek(offset)
        pe = stream.read(24)
    if len(pe) < 24 or pe[:4] != b"PE\0\0":
        fail(f"the {label} has no PE signature")
    machine = struct.unpack("<H", pe[4:6])[0]
    if machine == 0x14C:
        return "i386"
    if machine == 0x8664:
        return "x86_64"
    if machine == 0xAA64:
        return "aarch64"
    fail(f"the {label} has an unexpected PE machine: {machine:#x}")


def _safe_nsis_parts(raw: str, container: Path) -> tuple[str, ...]:
    if not raw or "\x00" in raw:
        fail(f"the NSIS listing {container} has an empty or malformed member path")
    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        fail(f"the NSIS listing {container} has an absolute member path: {raw!r}")
    parts = tuple(normalized.split("/"))
    if not parts or any(part in ("", ".", "..") for part in parts):
        fail(f"the NSIS listing {container} has an unsafe member path: {raw!r}")
    if any(":" in part for part in parts):
        fail(f"the NSIS listing {container} has an unsafe member path: {raw!r}")
    return parts


def _seven_zip_tool(seven_zip: Path) -> Path:
    tool = require_regular(Path(seven_zip), "7-Zip executable")
    if not os.access(tool, os.X_OK):
        fail("the 7-Zip executable is not executable")
    return tool


def list_nsis_entries(seven_zip: Path, installer: Path) -> list[dict]:
    tool = _seven_zip_tool(seven_zip)
    installer = require_regular(Path(installer), "Windows installer")
    try:
        completed = subprocess.run(
            [str(tool), "l", "-tNsis", "-slt", "-sccUTF-8", "-mmt=1", "--", str(installer.resolve())],
            check=False,
            capture_output=True,
            stdin=subprocess.DEVNULL,
            timeout=180,
        )
    except (OSError, subprocess.SubprocessError) as error:
        fail(f"7-Zip could not list the NSIS installer: {error.__class__.__name__}")
    if completed.returncode != 0:
        fail(f"7-Zip failed to list the NSIS installer with exit code {completed.returncode}")
    lines = completed.stdout.decode("utf-8", errors="replace").splitlines()
    separator = None
    for index, line in enumerate(lines):
        stripped = line.strip()
        if len(stripped) >= 10 and set(stripped) == {"-"}:
            separator = index
            break
    if separator is None:
        fail("7-Zip did not return an NSIS entry listing")
    header = lines[:separator]
    if "Type = Nsis" not in header:
        fail("7-Zip did not identify an NSIS installer")
    solid = "Solid = +" in header
    blocks: list[dict[str, str]] = []
    current: dict[str, str] = {}
    for line in lines[separator + 1:]:
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        if " = " in line:
            key, _, value = line.partition(" = ")
            key = key.strip()
            if key and key not in current:
                current[key] = value if key == "Path" else value.strip()
    if current:
        blocks.append(current)
    entries = [block for block in blocks if "Path" in block]
    if not entries:
        fail("7-Zip reported no files inside the NSIS installer")
    seen: set[tuple[str, ...]] = set()
    total = 0
    for entry in entries:
        parts = _safe_nsis_parts(entry["Path"], installer)
        key = tuple(part.casefold() for part in parts)
        if key in seen:
            fail(f"the NSIS installer has a duplicate member: {entry['Path']!r}")
        seen.add(key)
        if {"Symbolic Link", "Hard Link", "Copy Link"}.intersection(entry):
            fail(f"the NSIS installer member is a link: {entry['Path']!r}")
        if entry.get("Folder") == "+":
            continue
        size_text = entry.get("Size", "")
        # The NSIS handler cannot always report each member's size in a solid block.
        if not size_text and solid and entry.get("Solid") == "+":
            continue
        if re.fullmatch(r"[0-9]{1,20}", size_text) is None:
            fail(f"the NSIS installer member has no valid size: {entry['Path']!r}")
        total += int(size_text)
        if total > MAX_NSIS_EXTRACT_BYTES:
            fail("the NSIS installer payload exceeds the extraction bound")
    return entries


def _bundled_nsis_entry(entries: list[dict], installer: Path) -> dict:
    matches = []
    for entry in entries:
        if entry.get("Folder") == "+":
            continue
        parts = _safe_nsis_parts(entry["Path"], installer)
        if parts[-1].casefold() == "alloto-desktop.exe":
            matches.append(entry)
    if len(matches) != 1:
        fail(f"the NSIS installer must contain exactly one alloto-desktop.exe, found {len(matches)}")
    return matches[0]


def _stream_nsis_member(tool: Path, installer: Path, entry: dict, destination: Path) -> int:
    limit = min(MAX_NSIS_EXTRACT_BYTES, MAX_INSTALLER_BYTES)
    known_size = int(entry["Size"]) if entry.get("Size") else None
    if known_size == 0:
        fail("the listed bundled alloto-desktop.exe is empty")
    if known_size is not None and known_size > limit:
        fail("the bundled alloto-desktop.exe exceeds the extraction bound")
    bound = limit if known_size is None else known_size
    total = 0
    timed_out = threading.Event()
    try:
        # Use the literal member selector, not a glob or an on-disk archive path.
        with destination.open("xb") as output, subprocess.Popen(
            [str(tool), "x", "-tNsis", "-so", "-y", "-bso0", "-bsp0", "-bse0", "-mmt=1",
             "-spd", "-ssc", f"-i!{entry['Path']}", "--", str(installer.resolve())],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        ) as process:
            def expire() -> None:
                timed_out.set()
                process.kill()

            # A blocking pipe read (including on Windows) must not bypass the timeout.
            deadline = threading.Timer(NSIS_EXTRACT_TIMEOUT, expire)
            deadline.start()
            try:
                assert process.stdout is not None
                while chunk := process.stdout.read1(min(256 * 1024, bound - total + 1)):
                    total += len(chunk)
                    if total > bound:
                        if known_size is not None:
                            fail("the extracted alloto-desktop.exe does not match the listed size")
                        fail("the bundled alloto-desktop.exe exceeds the extraction bound")
                    output.write(chunk)
                status = process.wait()
            finally:
                deadline.cancel()
                if process.poll() is None:
                    process.kill()
                deadline.join()
    except OSError as error:
        if not timed_out.is_set():
            fail(f"7-Zip could not extract the bundled alloto-desktop.exe: {error.__class__.__name__}")
    if timed_out.is_set():
        fail("7-Zip timed out extracting the bundled alloto-desktop.exe")
    if status != 0:
        fail(f"7-Zip failed to extract the bundled alloto-desktop.exe with exit code {status}")
    if not total:
        fail("the extracted alloto-desktop.exe is empty")
    if known_size is not None and total != known_size:
        fail("the extracted alloto-desktop.exe does not match the listed size")
    return total


def inspect_windows_installer(installer: Path, seven_zip: Path) -> dict:
    installer = require_regular(Path(installer), "Windows installer")
    size = installer.stat().st_size
    if size <= 0 or size > MAX_INSTALLER_BYTES:
        fail(f"the Windows installer size is out of bounds: {size}")
    launcher = pe_machine(installer, label="Windows installer")
    if launcher != "i386":
        fail(f"the Windows NSIS installer launcher is {launcher}, expected the 32-bit i386 stub")
    tool = _seven_zip_tool(seven_zip)
    entries = list_nsis_entries(tool, installer)
    entry = _bundled_nsis_entry(entries, installer)
    with tempfile.TemporaryDirectory(prefix="alloto-nsis-") as extraction:
        bundled = Path(extraction) / "alloto-desktop.exe"
        bundled_size = _stream_nsis_member(tool, installer, entry, bundled)
        bundled_arch = pe_machine(bundled, label="bundled alloto-desktop.exe")
        if bundled_arch not in ("x86_64", "aarch64"):
            fail(f"the bundled alloto-desktop.exe has unexpected architecture {bundled_arch}")
        return {
            "installer": {
                "name": installer.name,
                "sha256": sha256_file(installer),
                "bytes": size,
                "launcher_pe_arch": launcher,
            },
            "bundled": {
                "name": "alloto-desktop.exe",
                "sha256": sha256_file(bundled),
                "bytes": bundled_size,
                "pe_arch": bundled_arch,
            },
        }


def windows_input(installer: Path, *, version: str, ref: str, sha: str,
                  run_id: str, run_attempt: str, arch: str, seven_zip: Path) -> dict:
    validate_context(version=version, ref=ref, sha=sha, run_id=run_id, run_attempt=run_attempt)
    if arch not in WINDOWS_TARGETS.values():
        fail("Windows arch must be x86_64 or aarch64")
    installer = require_regular(Path(installer), "Windows installer")
    expected = f"alloto-desktop_{version}_{PACKAGE_ARCH[arch]}-setup.exe"
    if installer.name != expected:
        fail(f"the Windows installer must be named {expected!r}")
    observed = inspect_windows_installer(installer, seven_zip)
    if observed["bundled"]["pe_arch"] != arch:
        fail(f"the bundled alloto-desktop.exe is {observed['bundled']['pe_arch']}, expected {arch}")
    digest = observed["installer"]["sha256"]
    size = observed["installer"]["bytes"]
    return {
        "schema": WINDOWS_SCHEMA,
        "kind": WINDOWS_KIND,
        "repository": REPOSITORY,
        "version": version,
        "ref": ref,
        "sha": sha,
        "run": {"id": run_id, "attempt": run_attempt, "arch": arch},
        "producer": {"hosted": True, "native": True, "arch": arch},
        "platform": "windows",
        "arch": arch,
        "files": [{"name": expected, "sha256": digest, "bytes": size}],
        "installer": {
            "name": expected,
            "sha256": digest,
            "bytes": size,
            "launcher_pe_arch": observed["installer"]["launcher_pe_arch"],
            "bundled": observed["bundled"],
        },
    }


def slice_metadata(root: Path, manifest: dict, archive: Path, *, signing_arch: str) -> dict:
    archive = require_regular(Path(archive), "source slice archive")
    digest = sha256_file(archive)
    source_manifest = require_regular(Path(root) / MANIFEST_NAME, "source-manifest.json")
    return {
        "schema": SLICE_SCHEMA,
        "kind": SLICE_KIND,
        "repository": REPOSITORY,
        "version": require_string(manifest, "version", "single source"),
        "ref": require_string(manifest, "ref", "single source"),
        "sha": require_string(manifest, "sha", "single source"),
        "arch": signing_arch,
        "run": require_mapping(manifest.get("run"), "single source run"),
        "producer": require_mapping(manifest.get("producer"), "single source producer"),
        "archive": {"name": Path(archive).name, "sha256": digest, "bytes": archive.stat().st_size},
        "source_manifest_sha256": sha256_file(source_manifest),
    }


def artifact_pattern(prefix: str) -> re.Pattern[str]:
    if prefix == "desktop-native":
        return re.compile(
            r"^desktop-native-(macos-aarch64|macos-x86_64|windows-x86_64|windows-aarch64)"
            r"-r([1-9][0-9]*)-a([1-9][0-9]*)$"
        )
    if prefix == "desktop-release-stage":
        return re.compile(r"^desktop-release-stage-r([1-9][0-9]*)-a([1-9][0-9]*)$")
    fail(f"unknown artifact prefix: {prefix!r}")


def _zip_member(info: zipfile.ZipInfo) -> tuple[tuple[str, ...], bool]:
    name = info.filename
    if not name or "\x00" in name:
        fail("the artifact zip has an empty or malformed member")
    if "\\" in name:
        fail(f"the artifact zip has a backslash member path: {name!r}")
    is_dir = name.endswith("/")
    trimmed = name[:-1] if is_dir else name
    if not trimmed or trimmed.startswith("/") or re.match(r"^[A-Za-z]:", trimmed):
        fail(f"the artifact zip has an absolute member path: {name!r}")
    parts = tuple(trimmed.split("/"))
    if any(part in ("", ".", "..") for part in parts):
        fail(f"the artifact zip has an unsafe member path: {name!r}")
    if any(":" in part or "\x00" in part for part in parts):
        fail(f"the artifact zip has an unsafe member path: {name!r}")
    mode = (info.external_attr >> 16) & 0xFFFF
    if mode:
        kind = stat.S_IFMT(mode)
        if kind == stat.S_IFLNK:
            fail(f"the artifact zip contains a symlink: {name!r}")
        if kind not in (0, stat.S_IFREG, stat.S_IFDIR):
            fail(f"the artifact zip contains a special file: {name!r}")
        if kind == stat.S_IFDIR:
            is_dir = True
        elif is_dir:
            fail(f"the artifact zip has a malformed directory entry: {name!r}")
    return parts, is_dir


def extract_verified_zip(archive: Path, destination: Path) -> None:
    archive = require_regular(Path(archive), "artifact archive")
    destination = require_new(Path(destination), "artifact extraction")
    size = archive.stat().st_size
    if size <= 0 or size > MAX_ARTIFACT_ZIP_BYTES:
        fail(f"the artifact archive size is out of bounds: {size}")
    try:
        with zipfile.ZipFile(archive) as bundle:
            infos = bundle.infolist()
            if not infos:
                fail("the artifact archive is empty")
            if len(infos) > MAX_ARTIFACT_MEMBERS:
                fail("the artifact archive has too many members")
            members: list[tuple[zipfile.ZipInfo, tuple[str, ...], bool]] = []
            seen: dict[tuple[str, ...], tuple[str, ...]] = {}
            directories: set[tuple[str, ...]] = set()
            total = 0
            for info in infos:
                if info.flag_bits & 0x1:
                    fail(f"the artifact zip member is encrypted: {info.filename!r}")
                if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                    fail(f"the artifact zip uses an unsupported compression method: {info.filename!r}")
                parts, is_dir = _zip_member(info)
                folded = tuple(part.casefold() for part in parts)
                if folded in seen:
                    fail(f"the artifact zip has a duplicate member: {info.filename!r}")
                seen[folded] = parts
                if is_dir:
                    directories.add(folded)
                else:
                    if info.file_size < 0:
                        fail(f"the artifact zip member has a negative size: {info.filename!r}")
                    total += info.file_size
                    if total > MAX_ARTIFACT_EXTRACT_BYTES:
                        fail("the artifact zip expands beyond the extraction bound")
                members.append((info, parts, is_dir))
            for folded in seen:
                for index in range(1, len(folded)):
                    prefix = folded[:index]
                    if prefix in seen and prefix not in directories:
                        fail("the artifact zip has a file conflicting with a directory path")
            destination.mkdir(mode=0o700, parents=False, exist_ok=False)
            try:
                total_written = 0
                for info, parts, is_dir in members:
                    target = destination.joinpath(*parts)
                    if is_dir:
                        target.mkdir(mode=0o700, parents=True, exist_ok=True)
                        continue
                    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    descriptor = os.open(
                        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, 0o600
                    )
                    member_written = 0
                    with os.fdopen(descriptor, "wb") as stream, bundle.open(info) as source:
                        while True:
                            chunk = source.read(1024 * 1024)
                            if not chunk:
                                break
                            member_written += len(chunk)
                            total_written += len(chunk)
                            if member_written > info.file_size or total_written > MAX_ARTIFACT_EXTRACT_BYTES:
                                fail("artifact zip member exceeds its recorded size")
                            stream.write(chunk)
                    if member_written != info.file_size:
                        fail("artifact zip member size does not match its directory entry")
                    target.chmod(0o600)
            except BaseException:
                shutil.rmtree(destination, ignore_errors=True)
                raise
    except zipfile.BadZipFile as error:
        fail(f"the artifact archive is not a readable zip: {error}")


def _download_verified_zip(api: GitHubActionsClient, identity: dict, zip_path: Path,
                           destination: Path) -> None:
    expected_sha256 = require_digest(identity, "sha256", "artifact identity")
    expected_size = require_size(identity, "size_in_bytes", "artifact identity")
    if expected_size > MAX_ARTIFACT_ZIP_BYTES:
        fail("the artifact archive exceeds the download bound")
    api.download_artifact(identity["id"], zip_path, size=expected_size)
    if zip_path.stat().st_size != expected_size:
        fail("the downloaded artifact archive size does not match the GitHub API")
    if sha256_file(zip_path) != expected_sha256:
        fail("the downloaded artifact archive digest does not match the GitHub API")
    extract_verified_zip(zip_path, destination)


def source_slice_archive(slice_dir: Path, meta: dict) -> Path:
    """Return the literal source-slice.tar whose bytes match the metadata."""
    archive_meta = require_mapping(meta.get("archive"), "source slice archive")
    name = require_string(archive_meta, "name", "source slice archive")
    if name != SLICE_ARCHIVE_NAME:
        fail(
            "the source slice archive metadata must name the literal "
            f"{SLICE_ARCHIVE_NAME!r}, got {name!r}"
        )
    archive = require_regular(Path(slice_dir) / name, "source slice archive")
    expected_digest = require_digest(archive_meta, "sha256", "slice archive")
    if sha256_file(archive) != expected_digest:
        fail("the source slice archive digest does not match its metadata")
    expected_bytes = require_size(archive_meta, "bytes", "slice archive")
    if archive.stat().st_size != expected_bytes:
        fail("the source slice archive size does not match its metadata")
    return archive


def verify_source_slice(slice_dir: Path, *, version: str, ref: str, sha: str,
                        signing_arch: str, origin_main: str) -> dict:
    meta = read_json(slice_dir / "slice.json", "slice.json")
    if meta.get("schema") != SLICE_SCHEMA or meta.get("kind") != SLICE_KIND:
        fail("the source slice metadata is not alloto-desktop-source-slice/v1")
    if meta.get("repository") != REPOSITORY:
        fail("the source slice is not from the reviewed repository")
    if meta.get("version") != version or meta.get("ref") != ref or meta.get("sha") != sha:
        fail("the source slice does not match this release")
    if meta.get("arch") != signing_arch:
        fail("the source slice architecture does not match this target")
    validate_macos_producer(meta.get("producer"), arch=signing_arch,
                            label="source slice producer")
    archive = source_slice_archive(slice_dir, meta)
    with tarfile.open(archive, "r:*") as tar:
        names = {_member_parts(member) for member in tar}
    if not any(parts[0] == APP_NAME for parts in names):
        fail("the source slice archive has no Alloto.app")
    return meta


def require_arm_cross_producer(producer: dict, label: str) -> dict:
    """The rehearsal consumes only the exact Intel-to-ARM cross producer."""
    producer = validate_macos_producer(producer, arch=ARM_REHEARSAL_ARCH, label=label)
    if producer.get("native") is not False or producer.get("arch") != MACOS_ARM_CROSS_HOST:
        fail(f"the {label} is not the exact Intel-to-ARM cross producer")
    return producer


def build_rehearsal_dmg(app: Path, dmg: Path, *, version: str) -> Path:
    """Build the unsigned ARM companion DMG from the exact verified app."""
    stable_version(version)
    app = require_directory(Path(app), "Alloto.app")
    verify_mac_app(app, ARM_REHEARSAL_ARCH, version)
    dmg = Path(dmg)
    expected_name = f"Alloto_{version}_aarch64.dmg"
    if dmg.name != expected_name:
        fail(f"the rehearsal DMG must be named {expected_name!r}, got {dmg.name!r}")
    if sys.platform != "darwin":
        fail("building the rehearsal DMG requires macOS hdiutil")
    require_directory(dmg.parent, "rehearsal DMG directory")
    require_new(dmg, "rehearsal DMG")
    # Match the sibling sealer: ditto the verified bundle into a private stage,
    # then create one compressed read-only image with hdiutil. This never
    # mounts, signs, notarizes, or launches the result.
    try:
        with tempfile.TemporaryDirectory(prefix="alloto-rehearsal-dmg-") as raw:
            stage_root = Path(raw)
            stage = stage_root / APP_NAME
            subprocess.run([DITTO, str(app), str(stage)], check=True)
            os.symlink("/Applications", stage_root / "Applications")
            subprocess.run(
                [HDIUTIL, "create", "-volname", "Alloto", "-srcfolder", str(stage_root),
                 "-ov", "-format", "UDZO", str(dmg)],
                check=True,
            )
    except subprocess.CalledProcessError as error:
        fail(f"building the rehearsal DMG failed: {error}")
    require_regular(dmg, "rehearsal DMG")
    size = dmg.stat().st_size
    if size <= 0 or size > MAX_REHEARSAL_DMG_BYTES:
        fail(f"the rehearsal DMG size is out of bounds: {size}")
    return dmg


def rehearsal_dmg(dmg: Path, app: Path, *, version: str, ref: str, sha: str,
                  run_id: str, run_attempt: str, producer_arch: str,
                  native: bool) -> dict:
    """Record one unsigned ARM DMG companion without signing or mounting it."""
    validate_context(version=version, ref=ref, sha=sha, run_id=run_id,
                     run_attempt=run_attempt)
    dmg = require_regular(Path(dmg), "rehearsal DMG")
    expected_name = f"Alloto_{version}_aarch64.dmg"
    if dmg.name != expected_name:
        fail(f"the rehearsal DMG must be named {expected_name!r}, got {dmg.name!r}")
    size = dmg.stat().st_size
    if size <= 0 or size > MAX_REHEARSAL_DMG_BYTES:
        fail(f"the rehearsal DMG size is out of bounds: {size}")
    app_record = verify_mac_app(Path(app), ARM_REHEARSAL_ARCH, version)
    producer = {"hosted": True, "native": native, "arch": producer_arch}
    require_arm_cross_producer(producer, "rehearsal DMG producer")
    return {
        "schema": REHEARSAL_DMG_SCHEMA,
        "kind": REHEARSAL_DMG_KIND,
        "repository": REPOSITORY,
        "version": version,
        "ref": ref,
        "sha": sha,
        "arch": ARM_REHEARSAL_ARCH,
        "run": {"id": run_id, "attempt": run_attempt, "arch": ARM_REHEARSAL_ARCH},
        "producer": producer,
        "app": app_record,
        "dmg": {
            "name": expected_name,
            "sha256": sha256_file(dmg),
            "bytes": dmg.stat().st_size,
        },
    }


def verify_rehearsal_dmg(meta: dict, *, version: str, ref: str, sha: str,
                         run_id: str, attempt: str, dmg_path: Path,
                         source_app: dict) -> dict:
    meta = require_mapping(meta, "rehearsal DMG manifest")
    if set(meta) != {"schema", "kind", "repository", "version", "ref", "sha", "arch",
                     "run", "producer", "app", "dmg"}:
        fail("the rehearsal DMG manifest has unexpected fields")
    if meta.get("schema") != REHEARSAL_DMG_SCHEMA or meta.get("kind") != REHEARSAL_DMG_KIND:
        fail("the rehearsal DMG manifest has the wrong schema")
    if meta.get("repository") != REPOSITORY:
        fail("the rehearsal DMG is not from the reviewed repository")
    for key, expected in (("version", version), ("ref", ref), ("sha", sha),
                          ("arch", ARM_REHEARSAL_ARCH)):
        if meta.get(key) != expected:
            fail(f"the rehearsal DMG {key} does not match this rehearsal")
    run = require_mapping(meta.get("run"), "rehearsal DMG run")
    if set(run) != {"id", "attempt", "arch"}:
        fail("the rehearsal DMG run record has unexpected fields")
    if run.get("id") != run_id or run.get("attempt") != attempt:
        fail("the rehearsal DMG run/attempt does not match its artifact")
    if run.get("arch") != ARM_REHEARSAL_ARCH:
        fail("the rehearsal DMG run architecture does not match ARM64")
    require_arm_cross_producer(meta.get("producer"), "rehearsal DMG producer")
    app = require_mapping(meta.get("app"), "rehearsal DMG app")
    if app != source_app:
        fail("the rehearsal DMG app record does not match the source slice")
    dmg = require_mapping(meta.get("dmg"), "rehearsal DMG file")
    if set(dmg) != {"name", "sha256", "bytes"}:
        fail("the rehearsal DMG file record has unexpected fields")
    expected_name = f"Alloto_{version}_aarch64.dmg"
    if dmg.get("name") != expected_name:
        fail(f"the rehearsal DMG must be named {expected_name!r}")
    dmg_path = require_regular(Path(dmg_path), "rehearsal DMG")
    if dmg_path.name != expected_name:
        fail("the downloaded rehearsal DMG has an unexpected name")
    if dmg_path.stat().st_size <= 0 or dmg_path.stat().st_size > MAX_REHEARSAL_DMG_BYTES:
        fail("the downloaded rehearsal DMG size is out of bounds")
    expected_digest = require_digest(dmg, "sha256", "rehearsal DMG file")
    expected_bytes = require_size(dmg, "bytes", "rehearsal DMG file")
    if sha256_file(dmg_path) != expected_digest:
        fail("the rehearsal DMG digest does not match its manifest")
    if dmg_path.stat().st_size != expected_bytes:
        fail("the rehearsal DMG size does not match its manifest")
    return meta


def _rehearsal_rows(artifacts: list[dict], run_id: str) -> tuple[dict, dict]:
    sources: dict[str, dict] = {}
    companions: dict[str, dict] = {}
    for raw in artifacts:
        row = require_mapping(raw, "GitHub artifact row")
        name = row.get("name")
        if not isinstance(name, str):
            continue
        for pattern, bucket, label in (
            (ARM_SOURCE_ARTIFACT, sources, "ARM source slice"),
            (REHEARSAL_DMG_ARTIFACT, companions, "rehearsal DMG companion"),
        ):
            match = pattern.fullmatch(name)
            if match is None:
                continue
            observed_run, attempt = match.groups()
            if observed_run != run_id:
                fail(f"the {label} artifact {name} is not from this workflow run")
            if attempt in bucket:
                fail(f"multiple {label} artifacts claim attempt {attempt}")
            bucket[attempt] = row
            break
    return sources, companions


def _check_rehearsal_repo(repo: Path) -> tuple[Path, Path]:
    repo = require_directory(Path(repo), "rehearsal repository")
    stage = repo / "target" / "packager"
    if stage.exists() or stage.is_symlink():
        require_directory(stage, "packaging stage root")
        existing = sorted(path.name for path in stage.glob("macos-*"))
        if existing:
            fail(
                "an existing macOS packaging attempt would confuse the installed smoke: "
                f"{existing}"
            )
    return repo, stage


def _prepare_rehearsal_attempt(repo: Path) -> Path:
    repo, stage = _check_rehearsal_repo(repo)
    if stage.exists():
        pass
    else:
        target = repo / "target"
        if target.exists() or target.is_symlink():
            require_directory(target, "repository target root")
        else:
            target.mkdir(mode=0o700)
        stage.mkdir(mode=0o700)
    attempt = stage / ARM_REHEARSAL_ATTEMPT
    require_new(attempt, "rehearsal packaging attempt")
    attempt.mkdir(mode=0o700)
    out = attempt / "out"
    out.mkdir(mode=0o700)
    return out


def stage_arm_rehearsal(repo: Path, download_root: Path, *, version: str, ref: str,
                        sha: str, run_id: str, api: GitHubActionsClient) -> dict:
    """Stage one same-attempt ARM source slice and its unsigned DMG companion."""
    stable_version(version)
    if COMMIT_RE.fullmatch(sha) is None:
        fail("sha must be a full lowercase commit SHA")
    if RUN_MARKER.fullmatch(run_id) is None:
        fail("run id must be an exact numeric identifier")
    if ref != "refs/heads/main":
        fail("the ARM window rehearsal is manual-main only")
    _check_rehearsal_repo(Path(repo))
    artifacts = api.list_artifacts(run_id)
    sources, companions = _rehearsal_rows(artifacts, run_id)
    attempts = sorted(set(sources) & set(companions), key=int, reverse=True)
    if not attempts:
        fail("no same-attempt ARM source slice and DMG companion exist in this run")
    root = require_new(Path(download_root), "rehearsal download root")
    root.mkdir(mode=0o700, parents=False, exist_ok=False)
    attempt_dir: Path | None = None
    try:
        for attempt in attempts:
            try:
                job = api.prove_job(run_id, attempt, "macos-aarch64")
            except InputError:
                # The companion and source may both exist while the producer job
                # later failed; only a fully successful attempt is acceptable.
                continue
            source_row = sources[attempt]
            companion_row = companions[attempt]
            source_identity = api.prove_artifact(run_id, source_row["name"],
                                                 artifacts=artifacts)
            companion_identity = api.prove_artifact(run_id, companion_row["name"],
                                                    artifacts=artifacts)
            source_dir = root / f"source-a{attempt}"
            companion_dir = root / f"dmg-a{attempt}"
            _download_verified_zip(api, source_identity,
                                   root / f".source-a{attempt}.zip", source_dir)
            _download_verified_zip(api, companion_identity,
                                   root / f".dmg-a{attempt}.zip", companion_dir)
            source_meta = verify_source_slice(
                source_dir, version=version, ref=ref, sha=sha,
                signing_arch=ARM_REHEARSAL_ARCH, origin_main=sha,
            )
            if source_meta.get("run", {}).get("attempt") != attempt:
                fail("the ARM source slice attempt does not match its artifact name")
            extracted = root / f"extract-a{attempt}"
            unpack_slice(source_slice_archive(source_dir, source_meta), extracted)
            if sha256_file(extracted / MANIFEST_NAME) != require_digest(
                source_meta, "source_manifest_sha256", "slice.json"
            ):
                fail("the ARM source manifest digest does not match its slice metadata")
            manifest = read_json(extracted / MANIFEST_NAME, "source-manifest.json")
            manifest = validate_source_manifest(
                manifest, extracted / APP_NAME, version=version, ref=ref, sha=sha,
                signing_arch=ARM_REHEARSAL_ARCH, origin_main=sha,
            )
            require_arm_cross_producer(source_meta.get("producer"),
                                       "ARM source slice producer")
            require_arm_cross_producer(manifest.get("producer"),
                                       "ARM source manifest producer")
            if source_meta.get("producer") != manifest.get("producer"):
                fail("the ARM slice metadata and source manifest producers disagree")
            run = require_mapping(manifest.get("run"), "source run")
            if run.get("id") != run_id or run.get("attempt") != attempt:
                fail("the ARM source manifest run does not match its artifact")
            companion_path = companion_dir / f"Alloto_{version}_aarch64.dmg"
            verify_rehearsal_dmg(
                read_json(companion_dir / "companion.json", "companion.json"),
                version=version, ref=ref, sha=sha, run_id=run_id, attempt=attempt,
                dmg_path=companion_path, source_app=manifest["app"],
            )
            out = _prepare_rehearsal_attempt(Path(repo))
            attempt_dir = out.parent
            shutil.copytree(extracted / APP_NAME, out / APP_NAME, symlinks=False)
            shutil.copyfile(extracted / MANIFEST_NAME, out / MANIFEST_NAME)
            shutil.copyfile(companion_path, out / companion_path.name)
            os.chmod(out / MANIFEST_NAME, 0o600)
            os.chmod(out / companion_path.name, 0o600)
            if {entry.name for entry in os.scandir(out)} != {
                APP_NAME, MANIFEST_NAME, companion_path.name
            }:
                fail("the rehearsal packaging output has an unexpected layout")
            return {
                "schema": "alloto-desktop-arm-rehearsal-stage/v1",
                "kind": "alloto-desktop-arm-rehearsal-stage",
                "version": version,
                "ref": ref,
                "sha": sha,
                "run": {"id": run_id, "attempt": attempt},
                "job": job,
                "source": {
                    "artifact": source_identity["name"],
                    "artifact_id": source_identity["id"],
                    "zip_sha256": source_identity["sha256"],
                },
                "dmg": {
                    "artifact": companion_identity["name"],
                    "artifact_id": companion_identity["id"],
                    "zip_sha256": companion_identity["sha256"],
                    "name": companion_path.name,
                    "sha256": sha256_file(companion_path),
                    "bytes": companion_path.stat().st_size,
                },
                "staged": {"out": str(out)},
            }
        fail("no successful same-attempt ARM source slice and DMG companion exist")
    except BaseException:
        if attempt_dir is not None:
            shutil.rmtree(attempt_dir, ignore_errors=True)
        shutil.rmtree(root, ignore_errors=True)
        raise


def select(root: Path, prefix: str, *, version: str, ref: str, sha: str, run_id: str,
           out: Path, api: GitHubActionsClient) -> dict:
    artifact_rows = api.list_artifacts(run_id)
    pattern = artifact_pattern(prefix)
    groups: dict[str, list[dict]] = {}
    names: set[str] = set()
    for row in artifact_rows:
        row = require_mapping(row, "GitHub artifact row")
        name = row.get("name")
        if not isinstance(name, str):
            continue
        match = pattern.fullmatch(name)
        if match is None:
            continue
        if prefix == "desktop-native":
            target, observed_run, attempt = match.groups()
        else:
            observed_run, attempt = match.groups()
            target = "stage"
        if observed_run != run_id:
            fail(f"artifact {name} is not from this workflow run")
        if name in names:
            fail(f"multiple artifacts claim the name {name}")
        names.add(name)
        groups.setdefault(target, []).append(
            {"artifact": name, "attempt": attempt, "row": row}
        )
    expected = set(TARGETS) if prefix == "desktop-native" else {"stage"}
    if set(groups) != expected:
        missing = sorted(expected - set(groups))
        fail(f"missing successful producer artifacts for: {missing}")
    root_path = require_new(Path(root), "downloaded artifact root")
    root_path.mkdir(mode=0o700, parents=False, exist_ok=False)
    selected: dict[str, dict] = {}
    try:
        for target, candidates in groups.items():
            candidates.sort(key=lambda item: int(item["attempt"]), reverse=True)
            chosen = None
            seen_attempts: set[str] = set()
            for candidate in candidates:
                if candidate["attempt"] in seen_attempts:
                    fail(f"multiple artifacts claim the same attempt for {target}")
                seen_attempts.add(candidate["attempt"])
                try:
                    job = api.prove_job(run_id, candidate["attempt"], target)
                except InputError:
                    # A failed/partial attempt may have uploaded before another
                    # step failed; the next lower successful attempt is the one
                    # to reuse. If no attempt proves success, this fails below.
                    continue
                if job.get("conclusion") != "success":
                    continue
                identity = api.prove_artifact(
                    run_id, candidate["artifact"], artifacts=artifact_rows
                )
                name = candidate["artifact"]
                zip_path = root_path / f".{name}.zip"
                destination = root_path / name
                try:
                    _download_verified_zip(api, identity, zip_path, destination)
                finally:
                    try:
                        if zip_path.exists() and not zip_path.is_symlink():
                            zip_path.unlink()
                    except OSError:
                        pass
                candidate["job"] = job
                candidate["artifact_identity"] = identity
                candidate["dir"] = destination
                chosen = candidate
                break
            if chosen is None:
                fail(f"no successful producer attempt for {target}")
            if prefix == "desktop-native":
                if target in MACOS_TARGETS:
                    wire_arch, signing_arch = MACOS_TARGETS[target]
                    meta = verify_source_slice(
                        chosen["dir"], version=version, ref=ref, sha=sha,
                        signing_arch=signing_arch, origin_main=sha,
                    )
                    if meta.get("run", {}).get("attempt") != chosen["attempt"]:
                        fail("the source slice attempt does not match its artifact name")
                else:
                    meta = read_json(chosen["dir"] / "windows-input.json", "windows-input.json")
                    verify_windows_input(meta, version=version, ref=ref,
                                         sha=sha, run_id=run_id, attempt=chosen["attempt"],
                                         arch=WINDOWS_TARGETS[target], installer_path=chosen["dir"])
                chosen["meta"] = meta
            else:
                records = require_directory(chosen["dir"] / "alloto-release-records", "stage records")
                meta = read_json(records / "stage-manifest.json", "stage-manifest.json")
                if meta.get("version") != version or meta.get("sha") != sha:
                    fail("the stage manifest does not match this release")
                if meta.get("run", {}).get("id") != run_id:
                    fail("the stage manifest is not from this workflow run")
                chosen["meta"] = meta
            chosen["dir"] = str(chosen["dir"])
            selected[target] = chosen
    except BaseException:
        shutil.rmtree(root_path, ignore_errors=True)
        raise
    document = {
        "schema": SELECTION_SCHEMA,
        "kind": SELECTION_KIND,
        "prefix": prefix,
        "version": version,
        "ref": ref,
        "sha": sha,
        "run": {"id": run_id},
        "targets": selected,
    }
    write_json(Path(out), document)
    return document


def verify_windows_input(meta: dict, *, version: str, ref: str, sha: str,
                         run_id: str, attempt: str, arch: str,
                         installer_path: Path, seven_zip: Path | None = None) -> dict:
    if meta.get("schema") != WINDOWS_SCHEMA or meta.get("kind") != WINDOWS_KIND:
        fail("the Windows input metadata has the wrong schema")
    if meta.get("repository") != REPOSITORY:
        fail("the Windows input is not from the reviewed repository")
    for key in ("version", "ref", "sha"):
        expected = {"version": version, "ref": ref, "sha": sha}[key]
        if meta.get(key) != expected:
            fail(f"the Windows input {key} does not match this release")
    run = require_mapping(meta.get("run"), "Windows input run")
    if run.get("id") != run_id or run.get("attempt") != attempt:
        fail("the Windows input run/attempt does not match its artifact")
    if run.get("arch") != arch or meta.get("arch") != arch:
        fail("the Windows input architecture does not match its target")
    producer = require_mapping(meta.get("producer"), "Windows input producer")
    if set(producer) != {"hosted", "native", "arch"}:
        fail("the Windows input producer record has unexpected fields")
    if producer.get("hosted") is not True or producer.get("native") is not True:
        fail("the Windows input does not prove a hosted native producer")
    if producer.get("arch") != arch:
        fail("the Windows input producer architecture does not match its target")
    files = meta.get("files")
    if not isinstance(files, list) or len(files) != 1:
        fail("the Windows input must name exactly one installer file")
    entry = require_mapping(files[0], "Windows input file")
    name = require_string(entry, "name", "Windows input file")
    expected_name = f"alloto-desktop_{version}_{PACKAGE_ARCH[arch]}-setup.exe"
    if name != expected_name:
        fail(f"the Windows input installer must be named {expected_name!r}")
    installer = require_regular(Path(installer_path) / name, "Windows installer")
    expected_digest = require_digest(entry, "sha256", "Windows input file")
    expected_bytes = require_size(entry, "bytes", "Windows input file")
    if sha256_file(installer) != expected_digest:
        fail("the Windows installer digest does not match its input")
    if installer.stat().st_size != expected_bytes:
        fail("the Windows installer size does not match its input")
    if pe_machine(installer, label="Windows installer") != "i386":
        fail("the Windows NSIS installer launcher is not the expected 32-bit i386 stub")
    record = require_mapping(meta.get("installer"), "Windows input installer")
    if set(record) != {"name", "sha256", "bytes", "launcher_pe_arch", "bundled"}:
        fail("the Windows input installer record has unexpected fields")
    if (record.get("name") != name or record.get("sha256") != expected_digest
            or record.get("bytes") != expected_bytes):
        fail("the Windows input installer provenance does not match the installer file")
    if record.get("launcher_pe_arch") != "i386":
        fail("the Windows input launcher architecture is not the expected i386 NSIS stub")
    bundled = require_mapping(record.get("bundled"), "Windows input bundled executable")
    if set(bundled) != {"name", "sha256", "bytes", "pe_arch"}:
        fail("the Windows input bundled executable record has unexpected fields")
    if bundled.get("name") != "alloto-desktop.exe":
        fail("the Windows input bundled executable has an unexpected name")
    if bundled.get("pe_arch") != arch:
        fail("the bundled alloto-desktop.exe architecture does not match its target")
    require_digest(bundled, "sha256", "Windows input bundled executable")
    require_size(bundled, "bytes", "Windows input bundled executable")
    if seven_zip is not None:
        observed = inspect_windows_installer(installer, seven_zip)
        if observed["installer"]["launcher_pe_arch"] != "i386":
            fail("the observed Windows launcher architecture is not the expected i386 stub")
        if observed["bundled"] != {
            "name": bundled["name"],
            "sha256": bundled["sha256"],
            "bytes": bundled["bytes"],
            "pe_arch": bundled["pe_arch"],
        }:
            fail("the Windows input bundled executable record does not match the installer payload")
    return meta


def materialize(selection: Path, *, version: str, ref: str, sha: str, run_id: str,
                origin_main: str, mac_out: Path, windows_out: Path) -> dict:
    document = read_json(Path(selection), "selection.json")
    if document.get("schema") != SELECTION_SCHEMA or document.get("kind") != SELECTION_KIND:
        fail("the selection document has the wrong schema")
    if document.get("version") != version or document.get("sha") != sha:
        fail("the selection does not match this release")
    targets = require_mapping(document.get("targets"), "selection targets")
    if set(targets) != set(TARGETS):
        fail("the selection does not contain all four native targets")
    mac_out = require_new(Path(mac_out), "macOS source root")
    windows_out = require_new(Path(windows_out), "Windows input root")
    mac_out.mkdir(mode=0o700, parents=False, exist_ok=False)
    windows_out.mkdir(mode=0o700, parents=False, exist_ok=False)
    for target, wire_arch_signing in MACOS_TARGETS.items():
        wire_arch, signing_arch = wire_arch_signing
        candidate = require_mapping(targets.get(target), f"selection {target}")
        artifact_dir = Path(require_string(candidate, "dir", f"selection {target}"))
        expected_artifact = f"desktop-native-{target}-r{run_id}-a{require_string(candidate, 'attempt', target)}"
        if candidate.get("artifact") != expected_artifact:
            fail(f"the selected {target} artifact name is inconsistent")
        verify_source_slice(artifact_dir, version=version, ref=ref, sha=sha,
                            signing_arch=signing_arch, origin_main=origin_main)
        extracted = require_new(mac_out / f".{signing_arch}-extract", "slice extract")
        unpack_slice(artifact_dir / "source-slice.tar", extracted)
        meta = read_json(artifact_dir / "slice.json", "slice.json")
        if sha256_file(extracted / MANIFEST_NAME) != require_digest(
            meta, "source_manifest_sha256", "slice.json"
        ):
            fail(f"the {target} source manifest digest does not match its slice metadata")
        manifest = read_json(extracted / MANIFEST_NAME, "source-manifest.json")
        manifest = validate_source_manifest(
            manifest, extracted / APP_NAME, version=version, ref=ref, sha=sha,
            signing_arch=signing_arch, origin_main=origin_main,
        )
        # Both records were validated above; they must still name the exact same
        # native or Intel-to-ARM producer before this slice reaches the sealer.
        if meta.get("producer") != manifest.get("producer"):
            fail(f"the {target} slice metadata and source manifest producers disagree")
        run = require_mapping(manifest.get("run"), "source run")
        if run.get("attempt") != candidate.get("attempt") or run.get("id") != run_id:
            fail(f"the {target} source manifest run does not match its artifact")
        destination = mac_out / signing_arch
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        shutil.copytree(extracted / APP_NAME, destination / APP_NAME, symlinks=False)
        shutil.copyfile(extracted / MANIFEST_NAME, destination / MANIFEST_NAME)
        shutil.rmtree(extracted)
        if {entry.name for entry in os.scandir(destination)} != {APP_NAME, MANIFEST_NAME}:
            fail(f"the {signing_arch} source directory has an unexpected layout")
    if {entry.name for entry in os.scandir(mac_out)} != {"arm64", "x86_64"}:
        fail("the macOS source root must contain exactly arm64 and x86_64")
    for target, arch in WINDOWS_TARGETS.items():
        candidate = require_mapping(targets.get(target), f"selection {target}")
        artifact_dir = Path(require_string(candidate, "dir", f"selection {target}"))
        expected_artifact = f"desktop-native-{target}-r{run_id}-a{require_string(candidate, 'attempt', target)}"
        if candidate.get("artifact") != expected_artifact:
            fail(f"the selected {target} artifact name is inconsistent")
        meta = read_json(artifact_dir / "windows-input.json", "windows-input.json")
        verify_windows_input(
            meta, version=version, ref=ref, sha=sha, run_id=run_id,
            attempt=require_string(candidate, "attempt", target), arch=arch,
            installer_path=artifact_dir,
        )
        entry = meta["files"][0]
        destination = windows_out / arch
        destination.mkdir(mode=0o700, parents=False, exist_ok=False)
        shutil.copyfile(artifact_dir / entry["name"], destination / entry["name"])
        write_json(destination / "windows-input.json", meta)
    return {"version": version, "sha": sha, "run": {"id": run_id}, "macos": sorted(MACOS_TARGETS), "windows": sorted(WINDOWS_TARGETS)}


def _sealed_names(arch: str, version: str) -> tuple[str, str]:
    tag = "aarch64" if arch == "arm64" else "x64"
    return f"Alloto_{version}_{tag}.dmg", f"Alloto_{version}_{tag}.app.tar.gz"


def verify_sealed(sealed: Path, *, version: str, source: Path, selection: Path) -> dict:
    sealed = require_directory(Path(sealed), "sealed output root")
    if {entry.name for entry in os.scandir(sealed)} != {"arm64", "x86_64"}:
        fail("the sealed output must contain exactly arm64 and x86_64")
    source = require_directory(Path(source), "macOS source root")
    require_regular(Path(selection), "selection.json")
    records: dict[str, dict] = {}
    for arch in ("arm64", "x86_64"):
        arch_root = require_directory(sealed / arch, f"sealed {arch}")
        manifest = read_json(arch_root / "sealed-manifest.json", "sealed-manifest.json")
        if manifest.get("schema") != SEALED_SCHEMA or manifest.get("kind") != SEALED_KIND:
            fail("the sealed manifest has the wrong schema")
        if manifest.get("version") != version or manifest.get("arch") != arch:
            fail("the sealed manifest does not match this release")
        if manifest.get("app_notarized_and_stapled") is not True:
            fail("the sealed manifest does not prove app notarization and stapling")
        dmg_name, archive_name = _sealed_names(arch, version)
        if manifest.get("dmg") != dmg_name or manifest.get("archive") != archive_name:
            fail("the sealed manifest names unexpected artifacts")
        dmg = require_regular(arch_root / dmg_name, "signed DMG")
        archive = require_regular(arch_root / archive_name, "signed app archive")
        if sha256_file(dmg) != require_digest(manifest, "dmg_sha256", "sealed manifest"):
            fail("the signed DMG digest does not match the sealed manifest")
        if dmg.stat().st_size != require_size(manifest, "dmg_bytes", "sealed manifest"):
            fail("the signed DMG size does not match the sealed manifest")
        if sha256_file(archive) != require_digest(manifest, "archive_sha256", "sealed manifest"):
            fail("the signed app archive digest does not match the sealed manifest")
        if archive.stat().st_size != require_size(manifest, "archive_bytes", "sealed manifest"):
            fail("the signed app archive size does not match the sealed manifest")
        source_manifest = require_regular(source / arch / MANIFEST_NAME, "source-manifest.json")
        if sha256_file(source_manifest) != require_digest(
            manifest, "source_manifest_sha256", "sealed manifest"
        ):
            fail("the sealed manifest does not match the source manifest")
        app = require_directory(arch_root / APP_NAME, "signed Alloto.app")
        executable = require_regular(
            app / "Contents" / "MacOS" / "alloto-desktop", "signed app executable"
        )
        if sha256_file(executable) != require_digest(
            manifest, "app_executable_sha256", "sealed manifest"
        ):
            fail("the signed app executable digest does not match the sealed manifest")
        for entry in ("version", "arch"):
            if manifest.get(entry) != (version if entry == "version" else arch):
                fail("the sealed manifest identity is inconsistent")
        records[arch] = manifest
    return records


def stage_names(version: str) -> dict[str, str]:
    return {
        "macos-aarch64": f"Alloto-{version}-aarch64.dmg",
        "macos-x86_64": f"Alloto-{version}-x86_64.dmg",
        "windows-x86_64": f"Alloto-{version}-x86_64-setup.exe",
        "windows-aarch64": f"Alloto-{version}-aarch64-setup.exe",
    }


def stage_path(version: str, target: str, name: str) -> str:
    os_name, arch = target.split("-", 1)
    return f"v{version}/{os_name}/{arch}/{name}"


def build_stage(sealed: Path, windows: Path, *, version: str, ref: str, sha: str,
                run_id: str, source: Path, selection: Path, out: Path,
                records_out: Path) -> dict:
    require_new(Path(out), "stage root")
    require_new(Path(records_out), "stage records root")
    sealed_records = verify_sealed(sealed, version=version, source=source, selection=selection)
    source_manifest_digests = {
        arch: sha256_file(Path(source) / arch / MANIFEST_NAME) for arch in ("arm64", "x86_64")
    }
    names = stage_names(version)
    files: list[dict] = []
    for target in ("macos-aarch64", "macos-x86_64"):
        arch = "arm64" if target == "macos-aarch64" else "x86_64"
        wire = "aarch64" if arch == "arm64" else "x86_64"
        source_dmg = Path(sealed) / arch / sealed_records[arch]["dmg"]
        destination = Path(out) / "desktop" / stage_path(version, target, names[target])
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source_dmg, destination)
        files.append({
            "target": target,
            "os": "macos",
            "arch": wire,
            "path": stage_path(version, target, names[target]),
            "name": names[target],
            "size": destination.stat().st_size,
            "sha256": sha256_file(destination),
            "source_manifest_sha256": source_manifest_digests[arch],
            "sealed_manifest_sha256": sha256_file(
                Path(sealed) / arch / "sealed-manifest.json"
            ),
        })
    for target in ("windows-x86_64", "windows-aarch64"):
        arch = WINDOWS_TARGETS[target]
        meta = read_json(Path(windows) / arch / "windows-input.json", "windows-input.json")
        verify_windows_input(
            meta, version=version, ref=ref, sha=sha, run_id=run_id,
            attempt=require_string(meta.get("run", {}), "attempt", "windows run"),
            arch=arch, installer_path=Path(windows) / arch,
        )
        entry = meta["files"][0]
        source_installer = Path(windows) / arch / entry["name"]
        destination = Path(out) / "desktop" / stage_path(version, target, names[target])
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        shutil.copyfile(source_installer, destination)
        files.append({
            "target": target,
            "os": "windows",
            "arch": arch,
            "path": stage_path(version, target, names[target]),
            "name": names[target],
            "size": destination.stat().st_size,
            "sha256": sha256_file(destination),
            "producer_attempt": meta["run"]["attempt"],
            "producer_run": meta["run"]["id"],
            "launcher_pe_arch": meta["installer"]["launcher_pe_arch"],
            "bundled_executable": meta["installer"]["bundled"],
        })
    document = {
        "schema": STAGE_SCHEMA,
        "kind": STAGE_KIND,
        "repository": REPOSITORY,
        "version": version,
        "ref": ref,
        "sha": sha,
        "run": {"id": run_id},
        "files": files,
    }
    records_out.mkdir(mode=0o700, parents=False, exist_ok=False)
    write_json(Path(records_out) / "stage-manifest.json", document)
    for arch in ("arm64", "x86_64"):
        shutil.copyfile(
            Path(sealed) / arch / "sealed-manifest.json",
            Path(records_out) / f"sealed-{arch}.json",
        )
    return document


def verify_stage(artifact: Path, *, version: str, sha: str, run_id: str) -> dict:
    artifact = require_directory(Path(artifact), "stage artifact")
    stage = require_directory(artifact / "alloto-release-stage", "stage root")
    records = require_directory(artifact / "alloto-release-records", "stage records")
    document = read_json(records / "stage-manifest.json", "stage-manifest.json")
    if document.get("schema") != STAGE_SCHEMA or document.get("kind") != STAGE_KIND:
        fail("the stage manifest has the wrong schema")
    if document.get("version") != version or document.get("sha") != sha:
        fail("the stage manifest does not match this release")
    if document.get("run", {}).get("id") != run_id:
        fail("the stage manifest is not from this workflow run")
    files = document.get("files")
    if not isinstance(files, list) or len(files) != 4:
        fail("the stage manifest must list exactly four installers")
    names = stage_names(version)
    expected_paths = {
        f"desktop/{stage_path(version, target, names[target])}" for target in TARGETS
    }
    seen: set[str] = set()
    for entry in files:
        entry = require_mapping(entry, "stage file")
        target = require_string(entry, "target", "stage file")
        if target not in TARGETS or target in seen:
            fail("the stage manifest has an unexpected or duplicate target")
        seen.add(target)
        path = require_string(entry, "path", "stage file")
        if path != stage_path(version, target, names[target]):
            fail("the stage manifest has an unexpected installer path")
        file_path = require_regular(stage / "desktop" / path, "staged installer")
        if file_path.stat().st_size != require_size(entry, "size", "stage file"):
            fail("the staged installer size does not match its manifest")
        if sha256_file(file_path) != require_digest(entry, "sha256", "stage file"):
            fail("the staged installer digest does not match its manifest")
        if target in WINDOWS_TARGETS:
            if entry.get("arch") != WINDOWS_TARGETS[target]:
                fail("the staged Windows installer architecture does not match its target")
            if entry.get("launcher_pe_arch") != "i386":
                fail("the staged Windows installer launcher is not the expected i386 stub")
            require_string(entry, "producer_attempt", "stage file")
            require_string(entry, "producer_run", "stage file")
            bundled = require_mapping(entry.get("bundled_executable"), "stage file bundled executable")
            if set(bundled) != {"name", "sha256", "bytes", "pe_arch"}:
                fail("the staged Windows bundled executable record has unexpected fields")
            if bundled.get("name") != "alloto-desktop.exe":
                fail("the staged Windows bundled executable has an unexpected name")
            if bundled.get("pe_arch") != WINDOWS_TARGETS[target]:
                fail("the staged Windows bundled executable architecture does not match its target")
            require_digest(bundled, "sha256", "stage file bundled executable")
            require_size(bundled, "bytes", "stage file bundled executable")
    if seen != set(TARGETS):
        fail("the stage manifest is missing a target")
    actual = {
        path.relative_to(stage).as_posix()
        for path in Path(stage).rglob("*")
        if path.is_file()
    }
    if actual != expected_paths:
        fail("the stage root contains unexpected or missing files")
    for arch in ("arm64", "x86_64"):
        sealed = read_json(records / f"sealed-{arch}.json", "sealed manifest")
        if sealed.get("schema") != SEALED_SCHEMA or sealed.get("version") != version:
            fail("the recorded sealed manifest is inconsistent")
        if sealed.get("arch") != arch:
            fail("the recorded sealed manifest architecture is inconsistent")
        target = "macos-aarch64" if arch == "arm64" else "macos-x86_64"
        entry = next(item for item in files if item["target"] == target)
        if entry.get("sealed_manifest_sha256") != sha256_file(
            records / f"sealed-{arch}.json"
        ):
            fail("the recorded sealed manifest digest does not match the stage")
    return document


def write_rehearsal_plan(stage: Path, manifest: Path, *, version: str, ref: str,
                         sha: str, run_id: str, published_at: str, out: Path) -> dict:
    stage = require_directory(Path(stage), "stage root")
    document = read_json(Path(manifest), "stage-manifest.json")
    if document.get("schema") != STAGE_SCHEMA or document.get("version") != version:
        fail("the stage manifest is not usable for rehearsal")
    if document.get("sha") != sha or document.get("ref") != ref:
        fail("the stage manifest does not match the rehearsal context")
    files = document.get("files")
    if not isinstance(files, list) or len(files) != 4:
        fail("the stage manifest must list exactly four installers")
    run = "rehearsal"
    events: list[dict] = [
        {"kind": "run-start", "run": run, "trigger": "tag",
         "tag": f"v{version}", "version": version},
        {"kind": "approval", "run": run, "environment": "release", "approved": True},
    ]
    for entry in files:
        events.append({
            "kind": "artifact-upload", "run": run, "target": entry["target"],
            "version": version, "path": entry["path"],
        })
    events.append({
        "kind": "publish-latest", "run": run, "version": version,
        "manifest": {
            "version": version,
            "artifacts": [
                {"os": entry["os"], "arch": entry["arch"],
                 "version": version, "path": entry["path"]}
                for entry in files
            ],
        },
    })
    events.append({"kind": "run-complete", "run": run})
    plan = {
        "mode": "rehearsal",
        "concurrency": {"group": "desktop-release", "cancel_in_progress": False},
        "downloads": {
            "published_at": published_at,
            "artifact_dir": str((Path(stage).resolve() / "desktop")),
        },
        "events": events,
    }
    write_json(Path(out), plan)
    return plan


def command_find_attempt(args: argparse.Namespace) -> int:
    attempt = find_attempt(Path(args.repo), args.platform)
    package_version = read_package_version(Path(args.repo), args.platform)
    if args.version is not None and package_version != args.version:
        fail(f"packaging version {package_version} does not match {args.version}")
    print(attempt)
    return 0


def command_pack_slice(args: argparse.Namespace) -> int:
    root = Path(args.root)
    manifest = pack_slice(root, Path(args.archive))
    if args.meta_out:
        validate_context(version=args.version, ref=args.ref, sha=args.sha,
                         run_id=args.run_id, run_attempt=args.run_attempt)
        if manifest.get("version") != args.version:
            fail("the source manifest version does not match")
        if manifest.get("arch") != args.signing_arch:
            fail("the source manifest architecture does not match")
        validate_macos_producer(manifest.get("producer"), arch=args.signing_arch,
                                label="source manifest producer")
        run = require_mapping(manifest.get("run"), "source manifest run")
        if run.get("id") != args.run_id or run.get("attempt") != args.run_attempt:
            fail("the source manifest run/attempt does not match")
        if manifest.get("ref") != args.ref or manifest.get("sha") != args.sha:
            fail("the source manifest ref/SHA does not match")
        write_json(Path(args.meta_out), slice_metadata(
            root, manifest, Path(args.archive), signing_arch=args.signing_arch,
        ))
    return 0


def command_unpack_slice(args: argparse.Namespace) -> int:
    unpack_slice(Path(args.archive), Path(args.dest))
    return 0


def command_windows_input(args: argparse.Namespace) -> int:
    document = windows_input(
        Path(args.installer), version=args.version, ref=args.ref, sha=args.sha,
        run_id=args.run_id, run_attempt=args.run_attempt, arch=args.arch,
        seven_zip=Path(args.seven_zip),
    )
    write_json(Path(args.out), document)
    return 0


def command_select(args: argparse.Namespace) -> int:
    token = args.github_token or os.environ.get("GITHUB_TOKEN", "")
    api = GitHubActionsClient(token, repository=REPOSITORY)
    select(Path(args.root), args.prefix, version=args.version, ref=args.ref,
           sha=args.sha, run_id=args.run_id, out=Path(args.out), api=api)
    return 0


def command_materialize(args: argparse.Namespace) -> int:
    materialize(
        Path(args.selection), version=args.version, ref=args.ref, sha=args.sha,
        run_id=args.run_id, origin_main=args.origin_main,
        mac_out=Path(args.mac_out), windows_out=Path(args.windows_out),
    )
    return 0


def command_build_stage(args: argparse.Namespace) -> int:
    build_stage(
        Path(args.sealed), Path(args.windows), version=args.version, ref=args.ref,
        sha=args.sha, run_id=args.run_id, source=Path(args.source),
        selection=Path(args.selection), out=Path(args.out), records_out=Path(args.records_out),
    )
    return 0


def command_verify_stage(args: argparse.Namespace) -> int:
    verify_stage(Path(args.artifact), version=args.version, sha=args.sha, run_id=args.run_id)
    return 0


def command_build_rehearsal_dmg(args: argparse.Namespace) -> int:
    build_rehearsal_dmg(Path(args.app), Path(args.dmg), version=args.version)
    return 0


def command_record_dmg(args: argparse.Namespace) -> int:
    document = rehearsal_dmg(
        Path(args.dmg), Path(args.app), version=args.version, ref=args.ref,
        sha=args.sha, run_id=args.run_id, run_attempt=args.run_attempt,
        producer_arch=args.producer_arch, native=args.native,
    )
    write_json(Path(args.out), document)
    return 0


def command_stage_arm_rehearsal(args: argparse.Namespace) -> int:
    token = args.github_token or os.environ.get("GITHUB_TOKEN", "")
    api = GitHubActionsClient(token, repository=REPOSITORY)
    record = stage_arm_rehearsal(
        Path(args.repo), Path(args.download_root), version=args.version,
        ref=args.ref, sha=args.sha, run_id=args.run_id, api=api,
    )
    print(json.dumps(record, indent=2, sort_keys=True))
    return 0


def command_write_rehearsal_plan(args: argparse.Namespace) -> int:
    write_rehearsal_plan(
        Path(args.stage), Path(args.manifest), version=args.version, ref=args.ref,
        sha=args.sha, run_id=args.run_id, published_at=args.published_at, out=Path(args.out),
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)

    find = sub.add_parser("find-attempt", help="print the one fresh packaging attempt")
    find.add_argument("--repo", default=".")
    find.add_argument("--platform", choices=("macos", "windows"), required=True)
    find.add_argument("--version")
    find.set_defaults(func=command_find_attempt)

    pack = sub.add_parser("pack-slice", help="mode-preserving tar of one prepared macOS slice")
    pack.add_argument("--root", required=True)
    pack.add_argument("--archive", required=True)
    pack.add_argument("--meta-out")
    pack.add_argument("--version")
    pack.add_argument("--ref")
    pack.add_argument("--sha")
    pack.add_argument("--run-id")
    pack.add_argument("--run-attempt")
    pack.add_argument("--signing-arch", choices=("arm64", "x86_64"))
    pack.set_defaults(func=command_pack_slice)

    unpack = sub.add_parser("unpack-slice", help="safely extract one macOS source slice")
    unpack.add_argument("--archive", required=True)
    unpack.add_argument("--dest", required=True)
    unpack.set_defaults(func=command_unpack_slice)

    windows = sub.add_parser("windows-input", help="record one Windows installer's exact bytes")
    windows.add_argument("--installer", required=True)
    windows.add_argument("--version", required=True)
    windows.add_argument("--ref", required=True)
    windows.add_argument("--sha", required=True)
    windows.add_argument("--run-id", required=True)
    windows.add_argument("--run-attempt", required=True)
    windows.add_argument("--arch", choices=("x86_64", "aarch64"), required=True)
    windows.add_argument("--seven-zip", required=True,
                         help="7-Zip executable used to inspect the bundled alloto-desktop.exe")
    windows.add_argument("--out", required=True)
    windows.set_defaults(func=command_windows_input)

    selection = sub.add_parser("select", help="choose the highest successful producer attempt")
    selection.add_argument("--root", required=True)
    selection.add_argument("--prefix", choices=("desktop-native", "desktop-release-stage"),
                           required=True)
    selection.add_argument("--version", required=True)
    selection.add_argument("--ref", required=True)
    selection.add_argument("--sha", required=True)
    selection.add_argument("--run-id", required=True)
    selection.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN", ""),
                           help="read-only token for the same-run job/artifact proof")
    selection.add_argument("--out", required=True)
    selection.set_defaults(func=command_select)

    materialize_parser = sub.add_parser("materialize", help="assemble the sealer source and Windows inputs")
    materialize_parser.add_argument("--selection", required=True)
    materialize_parser.add_argument("--version", required=True)
    materialize_parser.add_argument("--ref", required=True)
    materialize_parser.add_argument("--sha", required=True)
    materialize_parser.add_argument("--run-id", required=True)
    materialize_parser.add_argument("--origin-main", required=True)
    materialize_parser.add_argument("--mac-out", required=True)
    materialize_parser.add_argument("--windows-out", required=True)
    materialize_parser.set_defaults(func=command_materialize)

    stage = sub.add_parser("build-stage", help="verify sealed installers and build the four-file stage")
    stage.add_argument("--sealed", required=True)
    stage.add_argument("--windows", required=True)
    stage.add_argument("--version", required=True)
    stage.add_argument("--ref", required=True)
    stage.add_argument("--sha", required=True)
    stage.add_argument("--run-id", required=True)
    stage.add_argument("--source", required=True)
    stage.add_argument("--selection", required=True)
    stage.add_argument("--out", required=True)
    stage.add_argument("--records-out", required=True)
    stage.set_defaults(func=command_build_stage)

    verify = sub.add_parser("verify-stage", help="verify the four installers and records before secrets")
    verify.add_argument("--artifact", required=True)
    verify.add_argument("--version", required=True)
    verify.add_argument("--sha", required=True)
    verify.add_argument("--run-id", required=True)
    verify.set_defaults(func=command_verify_stage)

    build_dmg = sub.add_parser(
        "build-rehearsal-dmg",
        help="build the unsigned ARM companion DMG from the verified app",
    )
    build_dmg.add_argument("--app", required=True)
    build_dmg.add_argument("--dmg", required=True)
    build_dmg.add_argument("--version", required=True)
    build_dmg.set_defaults(func=command_build_rehearsal_dmg)

    companion = sub.add_parser(
        "record-dmg", help="record one unsigned ARM DMG companion for the manual smoke"
    )
    companion.add_argument("--dmg", required=True)
    companion.add_argument("--app", required=True)
    companion.add_argument("--version", required=True)
    companion.add_argument("--ref", required=True)
    companion.add_argument("--sha", required=True)
    companion.add_argument("--run-id", required=True)
    companion.add_argument("--run-attempt", required=True)
    companion.add_argument("--producer-arch", choices=("arm64", "x86_64"), required=True)
    companion.add_argument("--native", action="store_true",
                           help="record a native producer; omitted means the Intel-to-ARM cross")
    companion.add_argument("--out", required=True)
    companion.set_defaults(func=command_record_dmg)

    arm = sub.add_parser(
        "stage-arm-rehearsal",
        help="stage the same-attempt ARM source slice and unsigned DMG companion",
    )
    arm.add_argument("--repo", required=True)
    arm.add_argument("--download-root", required=True)
    arm.add_argument("--version", required=True)
    arm.add_argument("--ref", required=True)
    arm.add_argument("--sha", required=True)
    arm.add_argument("--run-id", required=True)
    arm.add_argument("--github-token", default=os.environ.get("GITHUB_TOKEN", ""),
                     help="read-only token for the same-run job/artifact proof")
    arm.set_defaults(func=command_stage_arm_rehearsal)

    plan = sub.add_parser("write-rehearsal-plan", help="write the offline #116 rehearsal plan")
    plan.add_argument("--stage", required=True)
    plan.add_argument("--manifest", required=True)
    plan.add_argument("--version", required=True)
    plan.add_argument("--ref", required=True)
    plan.add_argument("--sha", required=True)
    plan.add_argument("--run-id", required=True)
    plan.add_argument("--published-at", required=True)
    plan.add_argument("--out", required=True)
    plan.set_defaults(func=command_write_rehearsal_plan)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except InputError as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"FAIL  {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
