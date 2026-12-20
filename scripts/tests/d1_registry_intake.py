#!/usr/bin/env python3
"""Immutable crates.io registry intake for the reviewed 5c2d40d closure.

This is the next Round 4 A2 dependency-only slice.  It is *not* the D1
candidate gate and it does not build Alloto.  It reuses the pinned #42 ledger
after verifying its exact bytes and downloads only the 638 crates.io registry
archives named by that lock.  The 18 Git-pinned packages, the three workspace
packages, the cold offline build, lifecycle, cancellation and cleanup remain
separate unproved work.

For every registry package the script:

* derives one lower-case ``https://static.crates.io/crates/...`` URL from the
  exact allowed ledger name, version and source; no URL, path, flag or
  environment override is accepted;
* requires the exact HTTPS origin, an empty query/fragment, no userinfo and no
  percent escapes, and refuses redirects before following them;
* uses only an empty proxy handler and the standard unauthenticated opener (no
  proxy, netrc, auth or cookie handler) with one fixed User-Agent header;
* streams the response into a private scratch file, bounds each archive and
  the total bytes, verifies the pinned Cargo.lock SHA-256 and discards the
  archive; nothing is retained for a later build.

The CLI takes no arguments, only prints a bounded JSON report and refuses
unless it runs in the exact official ``workflow_dispatch`` context on the
GitHub-hosted ``macos-15`` runner.  It never reads a candidate manifest,
executes a shell, invokes Cargo/Git or uses user configuration.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform as platform_module
import re
import shutil
import stat
import sys
import tempfile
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

# Byte/time bounds.  The total budget is far above the expected closure size
# but keeps a hostile or accidental response from growing without limit.
MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
REQUEST_TIMEOUT = 60
MAX_REPORT_BYTES = 256 * 1024

TEMP_PARENT = Path("/private/var/tmp")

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


def verify_reviewed_baseline() -> dict:
    return validate_baseline_ledger(inventory.derive_reviewed_ledger())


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


def artifacts_digest(artifacts: list[dict]) -> str:
    body = json.dumps(artifacts, sort_keys=True, separators=(",", ":"))
    return sha256_bytes(body.encode("utf-8"))


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # Let urllib fail the response, before it opens a new URL.


def build_downloader() -> urllib.request.OpenerDirector:
    """Build a proxy-free, credential-free, redirect-refusing HTTPS opener."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect(),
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
    return opener


def verify_private_dir(path: Path) -> dict:
    info = os.lstat(path)
    require(stat.S_ISDIR(info.st_mode), "scratch path is not a directory")
    require(not stat.S_ISLNK(info.st_mode), "scratch path is a link")
    require(info.st_uid == os.geteuid(), "scratch directory has an unexpected owner")
    require(info.st_mode & 0o077 == 0, "scratch directory is not private")
    return {
        "mode": stat.S_IMODE(info.st_mode),
        "uid": info.st_uid,
        "gid": info.st_gid,
    }


def make_scratch() -> Path:
    require(TEMP_PARENT.is_dir(), "trusted temp parent is missing")
    require(not TEMP_PARENT.is_symlink(), "trusted temp parent is a link")
    path = Path(
        tempfile.mkdtemp(prefix="alloto-registry-intake-", dir=str(TEMP_PARENT))
    )
    verify_private_dir(path)
    os.chmod(path, 0o700)
    return path


def download_registry_artifact(
    *,
    artifact: dict,
    destination: Path,
    opener: urllib.request.OpenerDirector,
    max_bytes: int,
) -> dict:
    """Download one derived artifact, enforce bounds, and verify its SHA-256."""
    checked = validate_artifact(artifact)
    url = checked["url"]
    expected = checked["checksum"]
    require(
        isinstance(max_bytes, int) and max_bytes > 0,
        "archive byte bound is invalid",
    )
    require(
        not os.path.lexists(destination),
        "registry archive destination already exists",
    )
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    digest = hashlib.sha256()
    total = 0
    try:
        with opener.open(request, timeout=REQUEST_TIMEOUT) as response:
            require(
                response.status == 200,
                "unexpected status downloading registry archive",
            )
            require(
                response.geturl() == url,
                "registry archive response URL changed",
            )
            with destination.open("xb") as handle:
                for chunk in iter(lambda: response.read(64 * 1024), b""):
                    total += len(chunk)
                    require(
                        total <= max_bytes,
                        "registry archive exceeded its byte bound",
                    )
                    digest.update(chunk)
                    handle.write(chunk)
    except OSError as exc:
        raise PreflightError(
            "could not download registry archive: "
            f"{checked['name']} {checked['version']}"
        ) from exc
    require(total > 0, "registry archive was empty")
    actual = digest.hexdigest()
    require(
        actual == expected,
        "registry archive checksum mismatch: "
        f"{checked['name']} {checked['version']}",
    )
    os.chmod(destination, 0o400)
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
        "checks": {},
        "limits": [
            "registry archives only: 638 crates.io crates; the 18 Git-pinned "
            "packages, 3 workspace packages and cold offline build are separate "
            "unproved work",
            "no candidate, #17, #31 or #36 execution, build, cache, accounts, "
            "sudo, lifecycle, cancellation, publish or deploy",
            "no client config, credentials, real user paths or application execution",
            "archives are hash-verified and discarded; nothing is retained for a "
            "later offline build",
            "the fixed-origin downloader rejects redirects and disables proxy, "
            "auth, cookie and netrc handling; no OS per-host egress rule is claimed",
            "TLS uses the runner's system trust store; integrity rests on the "
            "pinned Cargo.lock SHA-256 metadata, not certificate pinning",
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
        "registry_artifacts": REVIEWED_COUNTS["registry"],
    }
    report["checks"]["baseline_pins"] = True
    report["checks"]["reviewed_lock"] = True

    report["stage"] = "plan"
    artifacts = plan_registry_artifacts(ledger)
    plan_digest = artifacts_digest(artifacts)
    report["plan"] = {
        "count": len(artifacts),
        "origin": REGISTRY_DOWNLOAD_ORIGIN,
        "set_sha256": plan_digest,
    }
    report["checks"]["registry_count"] = True
    report["checks"]["urls_derived"] = True

    temp = None
    total_bytes = 0
    verified = 0
    try:
        report["stage"] = "download"
        temp = make_scratch()
        downloads = temp / "downloads"
        downloads.mkdir(mode=0o700)
        opener = build_downloader()
        for artifact in artifacts:
            remaining = MAX_TOTAL_BYTES - total_bytes
            require(remaining > 0, "registry intake exceeded its total byte bound")
            destination = downloads / (
                f"{artifact['name']}-{artifact['version']}.crate"
            )
            info = download_registry_artifact(
                artifact=artifact,
                destination=destination,
                opener=opener,
                max_bytes=min(MAX_ARCHIVE_BYTES, remaining),
            )
            total_bytes += info["bytes"]
            verified += 1
            destination.unlink()
            report["registry"] = {
                "origin": REGISTRY_DOWNLOAD_ORIGIN,
                "count": len(artifacts),
                "verified": verified,
                "bytes": total_bytes,
                "retained": False,
            }
        require(
            verified == len(artifacts) == REVIEWED_COUNTS["registry"],
            "registry intake did not verify the reviewed count",
        )
        require(
            total_bytes <= MAX_TOTAL_BYTES,
            "registry intake exceeded its total byte bound",
        )
        report["registry"] = {
            "origin": REGISTRY_DOWNLOAD_ORIGIN,
            "count": verified,
            "bytes": total_bytes,
            "set_sha256": plan_digest,
            "retained": False,
        }
        report["checks"]["approved_https_origin"] = True
        report["checks"]["redirects_refused"] = True
        report["checks"]["checksums_verified"] = True
        report["checks"]["download_bounds"] = True
        report["checks"]["archives_discarded"] = True
        report["stage"] = "complete"
        report["status"] = "passed"
        report["reason"] = (
            "all 638 crates.io registry archives named by the reviewed #42 ledger "
            "were fetched from the fixed HTTPS origin without redirects, proxy, "
            "ambient credentials or candidate input, matched their pinned Cargo.lock "
            "SHA-256 inside the byte bounds, and were discarded"
        )
    finally:
        if temp is not None:
            shutil.rmtree(temp, ignore_errors=True)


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
    except (
        PreflightError,
        OSError,
        ValueError,
        inventory.LedgerRejected,
    ) as exc:
        report["status"] = "failed"
        report["reason"] = f"{type(exc).__name__}: {exc}"
        exit_code = EXIT_FAILED
    finally:
        finish(report)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
