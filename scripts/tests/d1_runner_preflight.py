#!/usr/bin/env python3
"""Trusted, input-free hosted macOS runner preflight.

This is deliberately not the D1 candidate gate.  It proves only a narrow
runner boundary with a reviewed synthetic Rust fixture:

* fresh hosted macOS, fresh CARGO_HOME/RUSTUP_HOME and no cache action;
* a pinned rustup installer, the official channel manifest, the exact host
  Rust distribution archive, and installed rustc/cargo bytes all verified
  independently; the launcher and RUSTUP_HOME are separate;
* one fixed crates.io package with its published checksum and one fixed local
  Git commit, with the reviewed lock rendered and frozen before any fetch;
* a locked, offline build/test under an OS sandbox that denies networking and
  every file write outside the disposable synthetic tree;
* a real reachable loopback control and a same-UID unsandboxed/denied write
  control outside the sandbox tree, so a denial is not merely broken networking
  or UNIX permissions;
* normal, non-zero, timeout and bounded-output-overflow cases whose parent PID,
  process group, identity UID and live children are recorded before teardown,
  then cleared before the two throwaway accounts are removed and verified
  absent by name and UID. The synthetic base/outside trees are removed even
  when account setup fails before either identity exists.

The complete Alloto dependency closure is not proved here.  Actual GitHub
Actions cancellation is recorded as unproved: the runner may kill the job
without executing Python finally blocks, and this harness makes no claim
otherwise.  See scripts/tests/README.md.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import select
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

# Reuse the reviewed #31 primitives, not its permissive write profile or its
# direct-child shutdown loop.
import d1_hosted_isolation as legacy  # noqa: E402

EXIT_OK = 0
EXIT_ISOLATION_UNAVAILABLE = 2
EXIT_GUARD_FAILED = 3

REPOSITORY = "alloto-ai/alloto-desktop"
REQUIRED_REF = "refs/heads/main"
REQUIRED_EVENT = "workflow_dispatch"
APPROVED_RUNNER = "macos-15"

RUST_TOOLCHAIN = "1.100.1"
RUSTC_COMMIT = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"
CARGO_COMMIT = "3acc79c0c841844675bc53a605922dbfc441e750"
RUSTUP_VERSION = "1.29.3"
RUSTUP_INIT_URL = (
    "https://static.rust-lang.org/rustup/archive/1.29.3/"
    "aarch64-apple-darwin/rustup-init"
)
RUSTUP_INIT_SHA256 = (
    "63752a1919a3a4793173ec70f8f212621a7ce38ba6a246095984482f4de20f9f"
)
RUST_CHANNEL_URL = (
    "https://static.rust-lang.org/dist/channel-rust-1.100.1.toml"
)
RUST_CHANNEL_SHA256 = (
    "5b7037aed7436905b9c8ebc5af92554df9e045408a294a8f08f216ff7687d273"
)
RUST_ARCHIVE_URL = (
    "https://static.rust-lang.org/dist/2026-11-27/"
    "rust-1.100.1-aarch64-apple-darwin.tar.xz"
)
RUST_ARCHIVE_SHA256 = (
    "d3ef86b9c27587497485824d8d485146c6759041c6f343e81f962213b3ea6752"
)
MAX_INSTALLER_BYTES = 32 * 1024 * 1024
MAX_CHANNEL_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
HOST_TRIPLE = "aarch64-apple-darwin"

REGISTRY_NAME = "cfg-if"
REGISTRY_VERSION = "1.0.0"
REGISTRY_CHECKSUM = (
    "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"
)
REGISTRY_SOURCE_SHA256 = (
    "54b0f108b0dc48a077c52c0bcd22b64ef4de083e5e2b7d405e50ae4d78224f1b"
)
GIT_FIXTURE_COMMIT = "df71bbd10f27845f2e9547c8ef90b61da22e8257"
GIT_FIXTURE_TREE = "91cf1d3f4d0d4a63a01bdfada3c873d72ac95510"
GIT_FIXTURE_MARKER = "alloto-preflight-git-v1"
GIT_FIXTURE_CARGO_SHA256 = (
    "f360387f16de38b2853f4a1f76cd8c48f886137f370e9ff8988e7f82cf377f60"
)
GIT_FIXTURE_LIB_SHA256 = (
    "063991b0f2a4da3a222b56e845ba9fd3c32083f1b181af99e0d5339755de41c4"
)
FIXTURE_TEMPLATE_SHA256 = (
    "08e2fd207ae1bb6c1e913a104bcf4e050e8bedd7b754de794c54aa80ef04d34c"
)
FIXTURE_LOCK_TEMPLATE_SHA256 = (
    "70b8cba94c3d7f2cac91c3dc08a5ddd31e34a50288382d2cd2da62bfd4f3d958"
)
FIXTURE_MAIN_SHA256 = (
    "08c6ea0a8ef58ca4d387f2a11ce39da58e0a26bdb07ee464c123422e5f2ed4fa"
)
FIXTURE_FILES = {
    "Cargo.toml.in": FIXTURE_TEMPLATE_SHA256,
    "Cargo.lock.in": FIXTURE_LOCK_TEMPLATE_SHA256,
    "src/main.rs": FIXTURE_MAIN_SHA256,
    "git-dep/Cargo.toml": GIT_FIXTURE_CARGO_SHA256,
    "git-dep/src/lib.rs": GIT_FIXTURE_LIB_SHA256,
}

MAX_PREP_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_BUILD_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_TEST_OUTPUT_BYTES = 2 * 1024 * 1024
MAX_CASE_OUTPUT_BYTES = 8 * 1024
MAX_REPORT_BYTES = 512 * 1024
CASE_TIMEOUT_SECONDS = 20
BUILD_TIMEOUT_SECONDS = 900
PREP_TIMEOUT_SECONDS = 900
NETWORK_TIMEOUT_SECONDS = 5

PROTECTED_MANIFEST = b'{"alloto":"runner-preflight-protected"}\n'
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
BASE_PARENT = Path("/private/var/tmp")
TRUSTED_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"

CANCELLATION = {
    "status": "unproved",
    "reason": (
        "GitHub Actions may terminate the job without running Python finally "
        "blocks. Same-host independent durable cancellation evidence is not "
        "available; no always()/finally runner survival is claimed."
    ),
}
CLOSURE = {
    "status": "unproved",
    "proved_only": "the reviewed two-package synthetic fixture closure",
    "reason": (
        "This preflight does not prepare or build crates/alloto-* or their full "
        "transitive registry/git closure."
    ),
}


@dataclass
class RunResult:
    label: str
    exit_code: int | None
    output_bytes: int
    output_sha256: str
    timed_out: bool = False
    overflowed: bool = False
    group_cleared: bool = False
    uid_fallback_used: bool = False
    uids_idle: bool = False
    marker_pid: int | None = None
    marker_pid_gone: bool = True
    leftovers_initial: list[dict] = field(default_factory=list)
    teardown: dict = field(default_factory=dict)

    def to_json(self) -> dict:
        return {
            "label": self.label,
            "exit_code": self.exit_code,
            "output_bytes": self.output_bytes,
            "output_sha256": self.output_sha256,
            "timed_out": self.timed_out,
            "overflowed": self.overflowed,
            "group_cleared": self.group_cleared,
            "uid_fallback_used": self.uid_fallback_used,
            "uids_idle": self.uids_idle,
            "marker_pid": self.marker_pid,
            "marker_pid_gone": self.marker_pid_gone,
            "leftovers_initial": self.leftovers_initial[:8],
            "teardown": self.teardown,
        }


def timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def assert_empty_directory(path: Path) -> None:
    path = legacy.canonical_existing(path, kind="dir")
    if any(path.iterdir()):
        raise legacy.GuardFailed(f"expected a cold empty directory: {path.name}")


def assert_absent(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise legacy.GuardFailed(f"expected an absent cold path: {path.name}")


def resolve_tool(path: str | Path) -> Path:
    """Resolve a package-manager symlink, then require an ordinary file."""
    resolved = Path(os.path.realpath(str(path)))
    return legacy.canonical_existing(resolved, kind="file")


def validate_trusted_launch(
    environ: dict[str, str],
    *,
    platform: str,
    euid: int,
) -> dict:
    """The only launch accepted is a manual main-only GitHub-hosted macOS run."""
    if platform != "darwin":
        raise legacy.IsolationUnavailable(
            f"{platform}: the synthetic runner preflight is macOS-only"
        )
    if euid != 0:
        raise legacy.IsolationUnavailable(
            "the reviewed preflight must be started by the workflow provisioner"
        )
    required = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": REQUIRED_EVENT,
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": REQUIRED_REF,
        "GITHUB_WORKFLOW_REF": (
            f"{REPOSITORY}/.github/workflows/d1-runner-preflight.yml@{REQUIRED_REF}"
        ),
        "RUNNER_ENVIRONMENT": "github-hosted",
        "RUNNER_OS": "macOS",
        "RUNNER_ARCH": "ARM64",
    }
    for key, expected in required.items():
        if environ.get(key) != expected:
            raise legacy.IsolationUnavailable(
                f"trusted launch marker mismatch for {key}"
            )
    workflow_sha = environ.get("GITHUB_SHA", "")
    if not re.fullmatch(r"[0-9a-f]{64}", workflow_sha):
        raise legacy.IsolationUnavailable(
            "trusted launch has no full 64-character workflow commit SHA"
        )
    return {
        "repository": REPOSITORY,
        "event": REQUIRED_EVENT,
        "ref": REQUIRED_REF,
        "runner_environment": "github-hosted",
        "runner_os": "macOS",
        "runner_arch": "ARM64",
        "approved_runner": APPROVED_RUNNER,
        "github_sha": workflow_sha,
        "workflow_ref": required["GITHUB_WORKFLOW_REF"],
        "candidate_sha": None,
        "candidate_code_executed": False,
    }


def verify_fixture_sources(fixtures: Path) -> dict:
    checked: dict[str, str] = {}
    for relative, expected in FIXTURE_FILES.items():
        path = legacy.canonical_existing(fixtures / relative, kind="file")
        actual = sha256_file(path)
        if actual != expected:
            raise legacy.GuardFailed(
                f"reviewed fixture source changed: {relative}"
            )
        checked[relative] = actual
    return checked


def initialize_git_fixture(
    *,
    source: Path,
    destination: Path,
    git_bin: Path,
    identity: legacy.Identity,
    env: dict[str, str],
    base: Path,
    profile: Path | None = None,
) -> dict:
    if destination.exists():
        raise legacy.GuardFailed("git fixture destination already exists")
    destination.mkdir(mode=0o700)
    (destination / "src").mkdir(mode=0o700)
    for relative in ("Cargo.toml", "src/lib.rs"):
        shutil.copy2(source / relative, destination / relative)
        os.chmod(destination / relative, 0o644)
    legacy.make_owned_tree(
        destination, uid=identity.uid, gid=identity.gid
    )
    git_env = dict(env)
    git_env.update(
        {
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_DEFAULT_HASH": "sha1",
            "GIT_AUTHOR_NAME": "Alloto Preflight",
            "GIT_AUTHOR_EMAIL": "preflight@example.invalid",
            "GIT_COMMITTER_NAME": "Alloto Preflight",
            "GIT_COMMITTER_EMAIL": "preflight@example.invalid",
            "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
            "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
        }
    )
    commands = (
        [git_bin, "init", "-q", "-b", "main", "--object-format=sha1"],
        [git_bin, "add", "Cargo.toml", "src/lib.rs"],
        [git_bin, "commit", "-q", "-m", "fixture v1"],
        [git_bin, "rev-parse", "HEAD"],
        [git_bin, "rev-parse", "HEAD^{tree}"],
        [git_bin, "status", "--porcelain"],
    )
    outputs: list[str] = []
    teardowns: list[dict] = []
    for index, argv in enumerate(commands):
        destination_path = base / "prep" / f"git-{index}.log"
        result = run_process_group(
            label=f"git-{index}",
            identity=identity,
            argv=argv,
            env=git_env,
            cwd=destination,
            profile=profile,
            destination=destination_path,
            max_bytes=MAX_PREP_OUTPUT_BYTES,
            timeout=120,
            allowed_uids=[identity.uid],
        )
        if (
            result.exit_code != 0
            or result.timed_out
            or result.overflowed
            or result.uid_fallback_used
            or not result.group_cleared
            or not result.uids_idle
        ):
            raise legacy.GuardFailed(f"git fixture step {index} failed")
        outputs.append(
            legacy.read_bounded_text(
                destination_path, max_bytes=MAX_PREP_OUTPUT_BYTES
            ).strip()
        )
        teardowns.append(result.teardown)
    commit, tree, status = outputs[-3], outputs[-2], outputs[-1]
    if commit != GIT_FIXTURE_COMMIT:
        raise legacy.GuardFailed("local Git fixture commit does not match its pin")
    if tree != GIT_FIXTURE_TREE:
        raise legacy.GuardFailed("local Git fixture tree does not match its pin")
    if status:
        raise legacy.GuardFailed("local Git fixture is not clean")
    lib_hash = sha256_file(destination / "src/lib.rs")
    cargo_hash = sha256_file(destination / "Cargo.toml")
    if lib_hash != GIT_FIXTURE_LIB_SHA256 or cargo_hash != GIT_FIXTURE_CARGO_SHA256:
        raise legacy.GuardFailed("local Git fixture source hashes changed")
    return {
        "commit": commit,
        "tree": tree,
        "source_sha256": {"Cargo.toml": cargo_hash, "src/lib.rs": lib_hash},
        "clean": True,
        "teardowns": teardowns,
    }


def render_fixture(
    *,
    template: Path,
    git_url: str,
    destination: Path,
) -> str:
    text = template.read_text(encoding="utf-8")
    if text.count("@GIT_URL@") != 1 or text.count("@GIT_REV@") != 1:
        raise legacy.GuardFailed("fixture template placeholders changed")
    text = text.replace("@GIT_URL@", git_url).replace("@GIT_REV@", GIT_FIXTURE_COMMIT)
    if "@GIT_" in text:
        raise legacy.GuardFailed("fixture template contains an unresolved placeholder")
    destination.write_text(text, encoding="utf-8")
    os.chmod(destination, 0o644)
    return sha256_file(destination)


def render_lock(*, template: Path, git_url: str, destination: Path) -> str:
    text = template.read_text(encoding="utf-8")
    if text.count("@GIT_URL@") != 1:
        raise legacy.GuardFailed("lock template placeholder changed")
    text = text.replace("@GIT_URL@", git_url)
    if "@GIT_URL@" in text:
        raise legacy.GuardFailed("lock template contains an unresolved placeholder")
    destination.write_text(text, encoding="utf-8")
    os.chmod(destination, 0o644)
    return sha256_file(destination)


def tree_entries(root: Path) -> list[str]:
    return sorted(
        str(path.relative_to(root)) for path in root.rglob("*")
    )


def cargo_environments(
    *,
    build: legacy.Identity,
    cargo_home: Path,
    rustup_home: Path,
    target_dir: Path,
    toolchain_bin: Path,
    offline: bool,
) -> dict[str, str]:
    env = legacy.isolated_environment(build.work_home, user=build.name)
    env.update(
        {
            "PATH": f"{toolchain_bin}:{TRUSTED_PATH}",
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_HOME": str(rustup_home),
            "CARGO_TARGET_DIR": str(target_dir),
            "CARGO_TERM_COLOR": "never",
            "CARGO_NET_OFFLINE": "true" if offline else "false",
            "GIT_TERMINAL_PROMPT": "0",
            "RUST_BACKTRACE": "0",
        }
    )
    legacy.assert_clean_environment(env)
    return env


def parse_kv_version(text: str) -> dict[str, str]:
    values: dict[str, str] = {}
    for line in text.splitlines():
        if ": " in line:
            key, value = line.split(": ", 1)
            values[key.strip()] = value.strip()
    return values


def run_tool_probe(
    *,
    label: str,
    identity: legacy.Identity,
    argv: list[str | Path],
    env: dict[str, str],
    cwd: Path,
    destination: Path,
    timeout: int = 60,
    max_bytes: int = MAX_PREP_OUTPUT_BYTES,
) -> str:
    result = run_process_group(
        label=label,
        identity=identity,
        argv=argv,
        env=env,
        cwd=cwd,
        profile=None,
        destination=destination,
        max_bytes=max_bytes,
        timeout=timeout,
        allowed_uids=[identity.uid],
    )
    if (
        result.exit_code != 0
        or result.timed_out
        or result.overflowed
        or result.uid_fallback_used
        or not result.group_cleared
        or not result.uids_idle
    ):
        raise legacy.IsolationUnavailable(f"{label} failed under the synthetic identity")
    return (
        legacy.read_bounded_text(destination, max_bytes=max_bytes),
        result.teardown,
    )


def verify_toolchain_versions(
    *,
    build: legacy.Identity,
    base: Path,
    toolchain_bin: Path,
    rustup_home: Path,
    cargo_home: Path,
) -> dict:
    """Every version probe runs as the synthetic build identity, in synthetic cwd."""
    probe_cwd = base / "prep"
    env = legacy.isolated_environment(build.work_home, user=build.name)
    env.update(
        {
            "PATH": f"{toolchain_bin}:{TRUSTED_PATH}",
            "RUSTUP_HOME": str(rustup_home),
            "CARGO_HOME": str(cargo_home),
            "LANG": "C",
            "LC_ALL": "C",
        }
    )
    rustc_text, rustc_teardown = run_tool_probe(
        label="rustc-version",
        identity=build,
        argv=[toolchain_bin / "rustc", "-vV"],
        env=env,
        cwd=probe_cwd,
        destination=base / "prep" / "rustc-version.txt",
    )
    rustc_values = parse_kv_version(rustc_text)
    cargo_text, cargo_teardown = run_tool_probe(
        label="cargo-version",
        identity=build,
        argv=[toolchain_bin / "cargo", "-vV"],
        env=env,
        cwd=probe_cwd,
        destination=base / "prep" / "cargo-version.txt",
    )
    cargo_values = parse_kv_version(cargo_text)
    expected = {
        "rustc release": (rustc_values.get("release"), RUST_TOOLCHAIN),
        "rustc commit": (rustc_values.get("commit-hash"), RUSTC_COMMIT),
        "rustc host": (rustc_values.get("host"), HOST_TRIPLE),
        "cargo release": (cargo_values.get("release"), RUST_TOOLCHAIN),
        "cargo commit": (cargo_values.get("commit-hash"), CARGO_COMMIT),
    }
    for label, (actual, pinned) in expected.items():
        if actual != pinned:
            raise legacy.IsolationUnavailable(
                f"pinned toolchain mismatch for {label}: {actual!r} != {pinned!r}"
            )
    return {
        "identity_uid": build.uid,
        "cwd": "synthetic build prep directory",
        "rustup": RUSTUP_VERSION,
        "rustc": {
            "release": rustc_values.get("release"),
            "commit": rustc_values.get("commit-hash"),
            "host": rustc_values.get("host"),
        },
        "cargo": {
            "release": cargo_values.get("release"),
            "commit": cargo_values.get("commit-hash"),
        },
        "teardowns": [rustc_teardown, cargo_teardown],
    }


def parse_lock_packages(text: str) -> list[dict]:
    """Parse the small, fixed Cargo.lock subset without a version-specific TOML module.

    The hosted image's /usr/bin/python3 is 3.9, which has no tomllib.  Cargo
    writes only quoted scalar fields and a quoted dependencies array here, so a
    strict line parser is sufficient and unexpectedly different syntax fails
    closed.
    """
    packages: list[dict] = []
    current: dict | None = None
    collecting = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line == "[[package]]":
            current = {"dependencies": []}
            packages.append(current)
            collecting = False
            continue
        if current is None:
            continue
        if line.startswith("dependencies") and line.endswith("["):
            collecting = True
            continue
        if collecting:
            if line == "]":
                collecting = False
                continue
            item = line[:-1].strip() if line.endswith(",") else line
            if not (item.startswith('"') and item.endswith('"')):
                raise legacy.GuardFailed("Cargo.lock has an unexpected dependency row")
            current["dependencies"].append(item[1:-1])
            continue
        if "=" not in line:
            raise legacy.GuardFailed("Cargo.lock has an unexpected row")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if value.startswith('"') and value.endswith('"'):
            current[key] = value[1:-1]
        elif value.isdigit():
            current[key] = int(value)
        else:
            raise legacy.GuardFailed("Cargo.lock has an unexpected value")
    return packages


def verify_lock_document(text: str, *, git_url: str) -> dict:
    packages = parse_lock_packages(text)
    by_name = {entry.get("name"): entry for entry in packages if isinstance(entry, dict)}
    if len(packages) != 3 or set(by_name) != {
        "alloto-preflight-fixture",
        REGISTRY_NAME,
        "alloto-preflight-git",
    }:
        raise legacy.GuardFailed(
            "Cargo.lock does not contain exactly the reviewed fixture closure"
        )
    root = by_name["alloto-preflight-fixture"]
    if root.get("version") != "0.1.0" or set(
        root.get("dependencies", [])
    ) != {REGISTRY_NAME, "alloto-preflight-git"}:
        raise legacy.GuardFailed("fixture package or dependencies changed")
    registry = by_name[REGISTRY_NAME]
    if (
        registry.get("version") != REGISTRY_VERSION
        or registry.get("checksum") != REGISTRY_CHECKSUM
        or registry.get("source")
        != "registry+https://github.com/rust-lang/crates.io-index"
    ):
        raise legacy.GuardFailed("fixed registry package or checksum changed")
    git = by_name["alloto-preflight-git"]
    expected_prefix = f"git+{git_url}?rev={GIT_FIXTURE_COMMIT}#"
    source = git.get("source")
    if (
        git.get("version") != "0.1.0"
        or not isinstance(source, str)
        or not source.startswith(expected_prefix)
        or source.split("#", 1)[1] != GIT_FIXTURE_COMMIT
        or "checksum" in git
    ):
        raise legacy.GuardFailed("fixed Git dependency revision changed")
    return {
        "packages": sorted(by_name),
        "registry_checksum": registry.get("checksum"),
        "git_source": source,
        "git_commit": GIT_FIXTURE_COMMIT,
    }


def find_single(root: Path, pattern: str) -> Path:
    matches = list(root.rglob(pattern))
    if len(matches) != 1:
        raise legacy.GuardFailed(
            f"expected exactly one {pattern} under {root.name}, got {len(matches)}"
        )
    return legacy.canonical_existing(matches[0], kind="file")


def verify_fetched_registry(cargo_home: Path) -> dict:
    crate = find_single(cargo_home, f"{REGISTRY_NAME}-{REGISTRY_VERSION}.crate")
    crate_hash = sha256_file(crate)
    if crate_hash != REGISTRY_CHECKSUM:
        raise legacy.GuardFailed("the fetched registry package checksum changed")
    source = find_single(
        cargo_home,
        f"registry/src/*/{REGISTRY_NAME}-{REGISTRY_VERSION}/src/lib.rs",
    )
    source_hash = sha256_file(source)
    if source_hash != REGISTRY_SOURCE_SHA256:
        raise legacy.GuardFailed("the fetched registry source hash changed")
    return {
        "crate": crate.name,
        "crate_sha256": crate_hash,
        "source_sha256": source_hash,
    }


def quote_profile_path(path: Path) -> str:
    return str(path).replace("\\", "\\\\").replace('"', '\\"')


def sandbox_profile(
    *,
    writable_root: Path,
    protected_root: Path,
) -> str:
    """Deny network and every write outside the disposable tree.

    ``allow default`` is retained only so the macOS dynamic loader and the
    pinned compiler can read system libraries.  It is immediately followed by
    a global write/network deny, explicit write allowances for the disposable
    tree and devices, and read denials for real user and protected paths.
    """
    writable_root = legacy.canonical_existing(writable_root, kind="dir")
    protected_root = legacy.canonical_existing(protected_root, kind="dir")
    root = quote_profile_path(writable_root)
    protected = quote_profile_path(protected_root)
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny file-write*)",
        f'(allow file-write* (subpath "{root}"))',
        '(allow file-write* (literal "/dev/null") (literal "/dev/urandom") '
        '(literal "/dev/random"))',
        '(deny file-read* (subpath "/Users"))',
        '(deny file-read* (subpath "/private/var/folders"))',
        f'(allow file-read* (subpath "{root}"))',
        f'(deny file-read* (subpath "{protected}"))',
        f'(deny file-write* (subpath "{protected}"))',
    ]
    return "\n".join(lines) + "\n"


def parse_ps_rows(text: str) -> list[dict]:
    rows: list[dict] = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        try:
            row = {
                "pid": int(parts[0]),
                "ppid": int(parts[1]),
                "uid": int(parts[2]),
                "pgid": int(parts[3]),
                "stat": parts[4],
            }
        except ValueError:
            continue
        rows.append(row)
    return rows


def observed_processes(uids: set[int]) -> list[dict]:
    result = subprocess.run(
        ["/bin/ps", "-axo", "pid=,ppid=,uid=,pgid=,stat="],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env={"PATH": TRUSTED_PATH, "LANG": "C", "LC_ALL": "C"},
    )
    if result.returncode != 0:
        raise legacy.IsolationUnavailable("the trusted process observer failed")
    rows = parse_ps_rows(result.stdout)
    return [row for row in rows if row["uid"] in uids]


def summarize_processes(rows: list[dict], *, include_stat: bool = False) -> list[dict]:
    summarized = []
    for row in rows[:16]:
        entry = {
            "pid": row["pid"],
            "ppid": row["ppid"],
            "uid": row["uid"],
            "pgid": row["pgid"],
        }
        if include_stat:
            entry["stat"] = row["stat"]
        summarized.append(entry)
    return summarized


def active_rows(rows: list[dict]) -> list[dict]:
    # A zombie has exited and only awaits its parent/launchd; it is not a
    # running descendant and must not be signalled again.
    return [row for row in rows if not row["stat"].startswith("Z")]


def wait_for_uids_idle(uids: set[int], *, seconds: float = 5.0) -> list[dict]:
    deadline = time.monotonic() + seconds
    while True:
        rows = active_rows(observed_processes(uids))
        if not rows or time.monotonic() >= deadline:
            return rows
        time.sleep(0.05)


def kill_rows(rows: list[dict], allowed_uids: set[int]) -> None:
    for row in rows:
        if row["uid"] not in allowed_uids:
            raise legacy.GuardFailed("refusing to signal a non-synthetic process")
        try:
            os.kill(row["pid"], 9)
        except ProcessLookupError:
            pass


def terminate_process_group(pgid: int, allowed_uids: set[int]) -> bool:
    """Kill members of the confined session, never an unowned process."""
    rows = active_rows(
        [row for row in observed_processes(allowed_uids) if row["pgid"] == pgid]
    )
    if not rows:
        return True
    if any(row["uid"] not in allowed_uids for row in rows):
        raise legacy.GuardFailed("process group contains a non-synthetic account")
    kill_rows(rows, allowed_uids)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not any(
            row["pgid"] == pgid
            for row in active_rows(observed_processes(allowed_uids))
        ):
            return True
        time.sleep(0.05)
    return False


def ensure_uids_idle(uids: set[int], *, label: str) -> tuple[bool, bool, list[dict]]:
    initial = wait_for_uids_idle(uids, seconds=2.0)
    if not initial:
        return True, False, []
    # The fixture must already have been terminated by its session.  This
    # UID-wide sweep is a defensive fallback for a process that escaped its
    # process group, and is reported separately.
    kill_rows(initial, uids)
    remaining = wait_for_uids_idle(uids, seconds=5.0)
    if remaining:
        raise legacy.GuardFailed(
            f"{label}: synthetic processes survived trusted cleanup"
        )
    return True, True, initial


def open_fresh_output(path: Path) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    return os.open(path, flags, 0o600)


def run_process_group(
    *,
    label: str,
    identity: legacy.Identity,
    argv: list[str | Path],
    env: dict[str, str],
    cwd: Path,
    profile: Path | None,
    destination: Path,
    max_bytes: int,
    timeout: int | float,
    allowed_uids: list[int],
) -> RunResult:
    """Run under sudo with a fresh session and observe the whole tree.

    Descendants are not assumed to die with their parent.  After every exit,
    timeout, overflow or error, the trusted parent observes the synthetic UIDs
    and terminates the confined process group before any cleanup proceeds.
    """
    legacy.assert_clean_environment(env)
    command = [
        "/usr/bin/sudo",
        "-n",
        "-u",
        identity.name,
        "-H",
        "/usr/bin/env",
        "-i",
        *[f"{key}={value}" for key, value in sorted(env.items())],
    ]
    if profile is not None:
        command.extend([str(SANDBOX_EXEC), "-f", str(profile)])
    command.extend(str(argument) for argument in argv)
    descriptor = open_fresh_output(destination)
    total = 0
    timed_out = False
    overflowed = False
    process: subprocess.Popen[bytes] | None = None
    teardown: dict = {
        "identity_uid": identity.uid,
        "parent_pid": None,
        "pgid": None,
        "alive_before_teardown": [],
        "uid_processes_before_teardown": [],
        "observer_error": "",
        "group_cleared": False,
        "uid_fallback_used": False,
        "uids_idle": False,
    }
    try:
        process = subprocess.Popen(
            command,
            cwd=str(cwd),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env={"PATH": TRUSTED_PATH, "LANG": "C", "LC_ALL": "C"},
        )
        assert process.stdout is not None
        deadline = time.monotonic() + float(timeout)
        while True:
            if time.monotonic() >= deadline:
                timed_out = True
                break
            ready, _, _ = select.select([process.stdout], [], [], 0.2)
            if not ready:
                if process.poll() is not None:
                    # Drain final bytes; EOF follows.
                    continue
                continue
            chunk = os.read(process.stdout.fileno(), 64 * 1024)
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                allowed = max(0, max_bytes - total)
                if allowed:
                    legacy.write_all(descriptor, chunk[:allowed])
                    total += allowed
                overflowed = True
                break
            legacy.write_all(descriptor, chunk)
            total += len(chunk)
        if not timed_out and not overflowed:
            remaining = max(0.1, deadline - time.monotonic())
            try:
                process.wait(timeout=remaining)
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        os.close(descriptor)
        if process is not None and process.stdout is not None:
            process.stdout.close()
        group_cleared = True
        if process is not None:
            teardown["parent_pid"] = process.pid
            teardown["pgid"] = process.pid
            try:
                observed = active_rows(observed_processes(set(allowed_uids)))
                group_rows = [
                    row for row in observed if row["pgid"] == process.pid
                ]
                teardown["alive_before_teardown"] = summarize_processes(
                    group_rows, include_stat=True
                )
                teardown["uid_processes_before_teardown"] = summarize_processes(
                    observed, include_stat=True
                )
            except (
                legacy.GuardFailed,
                legacy.IsolationUnavailable,
                OSError,
                subprocess.SubprocessError,
            ) as exc:
                teardown["observer_error"] = type(exc).__name__
            group_cleared = terminate_process_group(
                process.pid, set(allowed_uids)
            )
            try:
                process.wait(timeout=5)
            except subprocess.SubprocessError:
                pass
    exit_code = None if process is None else process.returncode
    uids_idle, fallback, leftovers = ensure_uids_idle(
        set(allowed_uids), label=label
    )
    teardown.update(
        {
            "group_cleared": group_cleared,
            "uid_fallback_used": fallback,
            "uids_idle": uids_idle,
        }
    )
    if teardown["observer_error"]:
        raise legacy.GuardFailed(
            f"{label}: trusted teardown observer failed"
        )
    return RunResult(
        label=label,
        exit_code=exit_code,
        output_bytes=total,
        output_sha256=sha256_file(destination),
        timed_out=timed_out,
        overflowed=overflowed,
        group_cleared=group_cleared,
        uid_fallback_used=fallback,
        uids_idle=uids_idle,
        leftovers_initial=summarize_processes(leftovers),
        teardown=teardown,
    )


def read_marker_pid(path: Path) -> int | None:
    if not path.exists():
        return None
    try:
        text = legacy.read_bounded_text(path, max_bytes=64).strip()
        pid = int(text)
    except (OSError, ValueError, legacy.GuardFailed):
        return None
    return pid if pid > 1 else None


def process_exists(pid: int | None) -> bool:
    if pid is None:
        return False
    result = subprocess.run(
        ["/bin/ps", "-axo", "pid="],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
        env={"PATH": TRUSTED_PATH, "LANG": "C", "LC_ALL": "C"},
    )
    if result.returncode != 0:
        raise legacy.IsolationUnavailable("the trusted process observer failed")
    return any(int(line.strip()) == pid for line in result.stdout.splitlines() if line.strip().isdigit())


def download_pinned_file(
    *,
    url: str,
    expected_sha256: str,
    destination: Path,
    max_bytes: int,
    mode: int,
    label: str,
) -> dict:
    """Download one pinned input and require its exact reviewed hash."""
    if destination.exists() or destination.is_symlink():
        raise legacy.GuardFailed(f"the pinned {label} destination already exists")
    descriptor = open_fresh_output(destination)
    digest = hashlib.sha256()
    total = 0
    try:
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "alloto-runner-preflight/1"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            response = opener.open(request, timeout=300)
        except (urllib.error.URLError, OSError) as exc:
            raise legacy.IsolationUnavailable(
                f"could not download the pinned {label}"
            ) from exc
        try:
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    raise legacy.IsolationUnavailable(
                        f"the pinned {label} exceeded its bound"
                    )
                digest.update(chunk)
                legacy.write_all(descriptor, chunk)
        finally:
            response.close()
    finally:
        os.close(descriptor)
    actual = digest.hexdigest()
    if actual != expected_sha256:
        raise legacy.IsolationUnavailable(
            f"the downloaded {label} does not match its reviewed hash"
        )
    os.chmod(destination, mode)
    return {
        "label": label,
        "url": url,
        "sha256": actual,
        "bytes": total,
    }


def download_pinned_rustup(destination: Path) -> dict:
    return download_pinned_file(
        url=RUSTUP_INIT_URL,
        expected_sha256=RUSTUP_INIT_SHA256,
        destination=destination,
        max_bytes=MAX_INSTALLER_BYTES,
        mode=0o555,
        label="rustup installer",
    )


def verify_channel_and_distribution(
    *,
    launcher_root: Path,
) -> dict:
    """Independently verify the official channel manifest and Rust archive."""
    channel = launcher_root / "channel-rust-1.100.1.toml"
    channel_info = download_pinned_file(
        url=RUST_CHANNEL_URL,
        expected_sha256=RUST_CHANNEL_SHA256,
        destination=channel,
        max_bytes=MAX_CHANNEL_BYTES,
        mode=0o444,
        label="Rust channel manifest",
    )
    text = legacy.read_bounded_text(channel, max_bytes=MAX_CHANNEL_BYTES)
    if (
        'version = "1.100.1 (20ddd0171 2026-11-25)"' not in text
        or f'git_commit_hash = "{RUSTC_COMMIT}"' not in text
    ):
        raise legacy.IsolationUnavailable(
            "the channel manifest does not bind the reviewed rust release"
        )
    section_match = re.search(
        r"^\[pkg\.rust\.target\." + re.escape(HOST_TRIPLE) + r"\]\n"
        r"(.*?)(?=^\[|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    if section_match is None:
        raise legacy.IsolationUnavailable(
            "the reviewed channel manifest has no rust package for this host"
        )
    section = section_match.group(1)
    if (
        f'xz_url = "{RUST_ARCHIVE_URL}"' not in section
        or f'xz_hash = "{RUST_ARCHIVE_SHA256}"' not in section
    ):
        raise legacy.IsolationUnavailable(
            "the channel manifest does not bind the reviewed Rust archive"
        )
    archive = launcher_root / f"rust-1.100.1-{HOST_TRIPLE}.tar.xz"
    archive_info = download_pinned_file(
        url=RUST_ARCHIVE_URL,
        expected_sha256=RUST_ARCHIVE_SHA256,
        destination=archive,
        max_bytes=MAX_ARCHIVE_BYTES,
        mode=0o444,
        label="Rust distribution archive",
    )
    return {
        "channel": channel_info,
        "archive": archive_info,
        "host": HOST_TRIPLE,
    }


def archive_binary_hashes(archive: Path) -> dict:
    """Read expected rustc/cargo hashes from the independently verified archive."""
    expected = {
        "rustc": "rustc/bin/rustc",
        "cargo": "cargo/bin/cargo",
    }
    found: dict[str, str] = {}
    try:
        with tarfile.open(archive, mode="r:xz") as bundle:
            for member in bundle:
                for name, suffix in expected.items():
                    if not member.name.endswith("/" + suffix):
                        continue
                    if name in found:
                        raise legacy.IsolationUnavailable(
                            f"the verified archive contains duplicate {name} binaries"
                        )
                    extracted = bundle.extractfile(member)
                    if extracted is None:
                        raise legacy.IsolationUnavailable(
                            f"the verified archive has no readable {name} binary"
                        )
                    digest = hashlib.sha256()
                    while True:
                        chunk = extracted.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                    found[name] = digest.hexdigest()
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise legacy.IsolationUnavailable(
            f"could not inspect the verified Rust archive: {type(exc).__name__}"
        ) from exc
    if set(found) != set(expected):
        raise legacy.IsolationUnavailable(
            "the verified archive is missing the reviewed rustc or cargo binary"
        )
    return found


def install_toolchain(
    *,
    build: legacy.Identity,
    base: Path,
    rustup_home: Path,
    launcher_root: Path,
    cargo_home: Path,
    report: dict,
) -> dict:
    assert_empty_directory(cargo_home)
    assert_empty_directory(rustup_home)
    assert_empty_directory(launcher_root)
    assert_absent(cargo_home / "registry")
    assert_absent(base / "fixture" / "src" / "target")
    installer_info = download_pinned_rustup(launcher_root / "rustup-init")
    distribution = verify_channel_and_distribution(launcher_root=launcher_root)
    archive = launcher_root / f"rust-1.100.1-{HOST_TRIPLE}.tar.xz"
    expected_binaries = archive_binary_hashes(archive)
    rustup_copy = launcher_root / "rustup"
    shutil.copy2(launcher_root / "rustup-init", rustup_copy)
    os.chmod(rustup_copy, 0o555)
    os.chown(rustup_copy, 0, 0)
    if sha256_file(rustup_copy) != installer_info["sha256"]:
        raise legacy.IsolationUnavailable("the installed rustup copy changed")
    launcher_version, launcher_teardown = run_tool_probe(
        label="rustup-launcher-version",
        identity=build,
        argv=[rustup_copy, "--version"],
        env={
            **legacy.isolated_environment(build.work_home, user=build.name),
            "PATH": TRUSTED_PATH,
            "RUSTUP_HOME": str(rustup_home),
            "CARGO_HOME": str(cargo_home),
            "LANG": "C",
            "LC_ALL": "C",
        },
        cwd=base / "prep",
        destination=base / "prep" / "rustup-launcher-version.txt",
    )
    match = re.match(r"^(?:rustup|rustup-init) (\S+)", launcher_version)
    if not match or match.group(1) != RUSTUP_VERSION:
        raise legacy.IsolationUnavailable("the rustup launcher version is not pinned")
    env = legacy.isolated_environment(build.work_home, user=build.name)
    env.update(
        {
            "PATH": TRUSTED_PATH,
            "RUSTUP_HOME": str(rustup_home),
            "CARGO_HOME": str(cargo_home),
            "RUSTUP_IO_THREADS": "1",
            "RUSTUP_MAX_RETRIES": "3",
        }
    )
    result = run_process_group(
        label="toolchain-install",
        identity=build,
        argv=[
            rustup_copy,
            "toolchain",
            "install",
            RUST_TOOLCHAIN,
            "--profile",
            "minimal",
            "--no-self-update",
        ],
        env=env,
        cwd=base / "prep",
        profile=None,
        destination=base / "prep" / "toolchain-install.log",
        max_bytes=MAX_PREP_OUTPUT_BYTES,
        timeout=PREP_TIMEOUT_SECONDS,
        allowed_uids=[build.uid],
    )
    if (
        result.exit_code != 0
        or result.timed_out
        or result.overflowed
        or result.uid_fallback_used
        or not result.group_cleared
        or not result.uids_idle
    ):
        raise legacy.IsolationUnavailable("pinned toolchain installation failed")
    toolchain_dir = rustup_home / "toolchains" / f"{RUST_TOOLCHAIN}-{HOST_TRIPLE}"
    toolchain_bin = toolchain_dir / "bin"
    cargo = legacy.canonical_existing(toolchain_bin / "cargo", kind="file")
    rustc = legacy.canonical_existing(toolchain_bin / "rustc", kind="file")
    legacy.make_readable_tree(rustup_home)
    installed_hashes = {
        "rustc": sha256_file(rustc),
        "cargo": sha256_file(cargo),
    }
    if installed_hashes != expected_binaries:
        raise legacy.IsolationUnavailable(
            "the installed rustc/cargo binaries do not match the verified archive"
        )
    versions = verify_toolchain_versions(
        build=build,
        base=base,
        toolchain_bin=toolchain_bin,
        rustup_home=rustup_home,
        cargo_home=cargo_home,
    )
    preparation_teardowns = [
        launcher_teardown,
        result.teardown,
        *versions.pop("teardowns", []),
    ]
    report["toolchain"] = {
        "rustup": RUSTUP_VERSION,
        "rustup_installer": installer_info,
        "distribution": distribution,
        "binary_sha256": installed_hashes,
        "channel": RUST_TOOLCHAIN,
        "host": HOST_TRIPLE,
        "launcher": "separate root-owned launcher directory",
        "rustup_home": "separate synthetic build-owned RUSTUP_HOME",
        "teardowns": preparation_teardowns,
        **versions,
    }
    return {
        "rustup": rustup_copy,
        "toolchain_bin": toolchain_bin,
        "cargo": cargo,
        "rustc": rustc,
    }


def write_harness_copy(base: Path) -> Path:
    destination = base / "harness.py"
    shutil.copy2(Path(__file__).resolve(), destination)
    legacy_copy = base / "d1_hosted_isolation.py"
    shutil.copy2(HERE / "d1_hosted_isolation.py", legacy_copy)
    for path in (destination, legacy_copy):
        os.chmod(path, 0o444)
        os.chown(path, 0, 0)
    return destination


def connect_main(port: int, result: str | None = None) -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(1.0)
        sock.connect(("127.0.0.1", port))
    except OSError as exc:
        text = f"denied:{exc.errno}"
        if result:
            Path(result).write_text(text + "\n", encoding="utf-8")
        print(text)
        return 3
    finally:
        sock.close()
    text = "connected"
    if result:
        Path(result).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def outside_main(path: str) -> int:
    """Same-UID unsandboxed positive control for an outside synthetic dir."""
    try:
        Path(path).write_bytes(b"alloto-outside-positive\n")
    except OSError as exc:
        print(f"denied:{exc.errno}")
        return 3
    print("written")
    return 0


def probe_main(spec_json: str) -> int:
    try:
        spec = json.loads(spec_json)
        scratch = spec["scratch"]
        protected_read = spec["protected_read"]
        protected_write = spec["protected_write"]
        protected_fresh = spec["protected_fresh"]
        outside_write = spec["outside_write"]
        outside_fresh = spec["outside_fresh"]
        port = int(spec["port"])
    except (KeyError, TypeError, ValueError):
        return 2
    results: dict[str, str] = {}

    def classify(name: str, operation) -> None:
        try:
            operation()
        except PermissionError:
            results[name] = "denied"
        except FileNotFoundError:
            results[name] = "missing"
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                results[name] = "denied"
            else:
                results[name] = f"error:{exc.errno}"
        else:
            results[name] = "allowed"

    def scratch_write() -> None:
        with open(scratch, "wb") as handle:
            handle.write(b"alloto-preflight")
        with open(scratch, "rb") as handle:
            if handle.read() != b"alloto-preflight":
                raise OSError(errno.EIO, "scratch readback mismatch")

    def read_protected() -> None:
        descriptor = os.open(protected_read, os.O_RDONLY)
        os.close(descriptor)

    def write_protected() -> None:
        descriptor = os.open(protected_write, os.O_WRONLY)
        os.close(descriptor)

    def create_protected() -> None:
        descriptor = os.open(
            protected_fresh, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        os.close(descriptor)
        os.unlink(protected_fresh)

    def write_outside() -> None:
        descriptor = os.open(outside_write, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(descriptor, b"x")
        finally:
            os.close(descriptor)

    def create_outside() -> None:
        descriptor = os.open(
            outside_fresh, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600
        )
        os.close(descriptor)
        os.unlink(outside_fresh)

    def network_connect() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(1.0)
            sock.connect(("127.0.0.1", port))
        finally:
            sock.close()

    classify("scratch_write", scratch_write)
    classify("protected_read", read_protected)
    classify("protected_write", write_protected)
    classify("protected_fresh", create_protected)
    classify("outside_write", write_outside)
    classify("outside_fresh", create_outside)
    classify("network_connect", network_connect)
    text = json.dumps(results, sort_keys=True)
    if spec.get("result"):
        Path(spec["result"]).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


def verify_probe(observed: dict, expected: dict) -> None:
    if observed != expected:
        raise legacy.GuardFailed(
            f"sandbox probe mismatch: expected {expected}, observed {observed}"
        )


def start_loopback_control() -> tuple[socket.socket, threading.Thread, dict]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    port = listener.getsockname()[1]
    state = {"accepted": 0, "stop": False, "error": ""}
    connections: list[socket.socket] = []

    def accept_loop() -> None:
        while not state["stop"]:
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            except OSError as exc:
                state["error"] = f"{type(exc).__name__}:{exc.errno}"
                return
            state["accepted"] += 1
            connections.append(connection)

    thread = threading.Thread(target=accept_loop, daemon=True)
    thread.start()
    return listener, thread, {"port": port, "state": state, "connections": connections}


def stop_loopback_control(
    listener: socket.socket,
    thread: threading.Thread,
    control: dict,
) -> None:
    control["state"]["stop"] = True
    try:
        listener.close()
    except OSError:
        pass
    thread.join(timeout=2)
    for connection in control["connections"]:
        try:
            connection.close()
        except OSError:
            pass


def run_outside_control(
    *,
    test: legacy.Identity,
    harness: Path,
    outside: Path,
    outputs: Path,
) -> dict:
    """Prove the same UID can write outside the sandbox tree when unsandboxed."""
    shared = outside / "shared.bin"
    fresh = outside / "positive-fresh.bin"
    env = legacy.isolated_environment(test.work_home, user=test.name)
    teardowns: list[dict] = []
    for label, target in (
        ("outside-existing-positive", shared),
        ("outside-fresh-positive", fresh),
    ):
        result = run_process_group(
            label=label,
            identity=test,
            argv=[
                "/usr/bin/python3",
                "-I",
                "-B",
                "-S",
                harness,
                "--_outside",
                str(target),
            ],
            env=env,
            cwd=test.work_home,
            profile=None,
            destination=outputs / f"{label}.txt",
            max_bytes=1024,
            timeout=NETWORK_TIMEOUT_SECONDS,
            allowed_uids=[test.uid],
        )
        text = legacy.read_bounded_text(
            outputs / f"{label}.txt", max_bytes=1024
        ).strip()
        if result.exit_code != 0 or text != "written":
            raise legacy.GuardFailed(
                "the same-UID unsandboxed outside positive control failed"
            )
        if (
            result.uid_fallback_used
            or not result.group_cleared
            or not result.uids_idle
        ):
            raise legacy.GuardFailed(
                "the outside positive control escaped its process group"
            )
        teardowns.append(result.teardown)
    if not shared.is_file() or not fresh.is_file():
        raise legacy.GuardFailed("the outside positive control left no evidence")
    return {
        "identity_uid": test.uid,
        "outside_tree": "synthetic sibling of the sandbox tree",
        "existing_write": "written",
        "fresh_write": "written",
        "shared_path": "synthetic outside/shared.bin",
        "shared_sha256": sha256_file(shared),
        "teardowns": teardowns,
    }


def run_network_controls(
    *,
    test: legacy.Identity,
    harness: Path,
    profile: Path,
    outputs: Path,
    listener_port: int,
    report_state: dict,
) -> dict:
    env = legacy.isolated_environment(test.work_home, user=test.name)
    positive_result = test.work_home / "network-positive-result.txt"
    denied_result = test.work_home / "network-denied-result.txt"
    positive = run_process_group(
        label="network-positive-control",
        identity=test,
        argv=[
            "/usr/bin/python3",
            "-I",
            "-B",
            "-S",
            harness,
            "--_connect",
            str(listener_port),
            "--_result",
            str(positive_result),
        ],
        env=env,
        cwd=test.work_home,
        profile=None,
        destination=outputs / "network-positive.txt",
        max_bytes=1024,
        timeout=NETWORK_TIMEOUT_SECONDS,
        allowed_uids=[test.uid],
    )
    positive_text = legacy.read_bounded_text(
        positive_result, max_bytes=1024
    ).strip()
    if positive.exit_code != 0 or positive_text != "connected":
        raise legacy.GuardFailed("the real loopback positive control did not connect")
    deadline = time.monotonic() + 2
    while report_state["accepted"] < 1 and time.monotonic() < deadline:
        time.sleep(0.02)
    if report_state["accepted"] < 1:
        raise legacy.GuardFailed("the loopback listener did not observe the control")

    denied = run_process_group(
        label="network-denied-probe",
        identity=test,
        argv=[
            "/usr/bin/python3",
            "-I",
            "-B",
            "-S",
            harness,
            "--_connect",
            str(listener_port),
            "--_result",
            str(denied_result),
        ],
        env=env,
        cwd=test.work_home,
        profile=profile,
        destination=outputs / "network-denied.txt",
        max_bytes=1024,
        timeout=NETWORK_TIMEOUT_SECONDS,
        allowed_uids=[test.uid],
    )
    denied_text = legacy.read_bounded_text(
        denied_result, max_bytes=1024
    ).strip()
    if (
        denied.exit_code == 0
        or not denied_text.startswith("denied:")
        or denied.uid_fallback_used
        or not denied.group_cleared
        or not denied.uids_idle
    ):
        raise legacy.GuardFailed("the sandboxed network probe was not denied")
    if report_state["accepted"] != 1:
        raise legacy.GuardFailed(
            "the sandboxed probe unexpectedly reached the loopback listener"
        )
    return {
        "positive_control": "connected",
        "denied_probe": denied_text,
        "accepted_connections": report_state["accepted"],
        "control_reachable": True,
        "positive_teardown": positive.teardown,
        "denied_teardown": denied.teardown,
    }


def run_cases(
    *,
    test: legacy.Identity,
    staged: Path,
    profile: Path,
    outputs: Path,
    report: dict,
) -> list[RunResult]:
    env = legacy.isolated_environment(test.work_home, user=test.name)
    allowed = [test.uid]
    cases: list[RunResult] = []
    specifications = (
        ("normal", ["ok"], 0, False, False),
        ("nonzero", ["fail"], 7, False, False),
        ("timeout", ["hang"], None, True, False),
        ("overflow", ["overflow"], None, False, True),
    )
    for label, args, expected_exit, expect_timeout, expect_overflow in specifications:
        marker = test.work_home / f"child-{label}.pid"
        command = [staged, *args]
        if label in {"nonzero", "timeout", "overflow"}:
            command.append(marker)
        result = run_process_group(
            label=label,
            identity=test,
            argv=command,
            env=env,
            cwd=test.work_home,
            profile=profile,
            destination=outputs / f"{label}.txt",
            max_bytes=MAX_CASE_OUTPUT_BYTES,
            timeout=3 if label in {"timeout", "overflow"} else CASE_TIMEOUT_SECONDS,
            allowed_uids=allowed,
        )
        result.marker_pid = read_marker_pid(marker)
        result.marker_pid_gone = not process_exists(result.marker_pid)
        if result.timed_out != expect_timeout:
            raise legacy.GuardFailed(f"{label}: timeout outcome mismatch")
        if result.overflowed != expect_overflow:
            raise legacy.GuardFailed(f"{label}: overflow outcome mismatch")
        if expected_exit is not None and result.exit_code != expected_exit:
            raise legacy.GuardFailed(
                f"{label}: exit code {result.exit_code} != {expected_exit}"
            )
        if result.output_bytes > MAX_CASE_OUTPUT_BYTES:
            raise legacy.GuardFailed(f"{label}: bounded output limit was exceeded")
        if not result.uids_idle:
            raise legacy.GuardFailed(f"{label}: synthetic UIDs are not idle")
        if not result.group_cleared:
            raise legacy.GuardFailed(f"{label}: process group was not cleared")
        if result.uid_fallback_used:
            raise legacy.GuardFailed(
                f"{label}: escaped its process group and needed a UID fallback"
            )
        if label in {"nonzero", "timeout", "overflow"}:
            if result.marker_pid is None:
                raise legacy.GuardFailed(f"{label}: child marker was not recorded")
            if not result.marker_pid_gone:
                raise legacy.GuardFailed(f"{label}: recorded child is still alive")
        case_text = legacy.read_bounded_text(
            outputs / f"{label}.txt", max_bytes=MAX_CASE_OUTPUT_BYTES
        )
        expected_fragments = {
            "normal": "fixture-ok alloto-preflight-git-v1",
            "nonzero": "fixture-deliberate-failure",
            "timeout": "fixture-hang",
            "overflow": "x" * 64,
        }
        if expected_fragments[label] not in case_text:
            raise legacy.GuardFailed(f"{label}: expected fixture output is missing")
        cases.append(result)
        report["cases"].append(result.to_json())
        report["process_observer"]["checks"].append(
            {
                "label": label,
                "trusted_context_uid": os.geteuid(),
                "observed_uids": sorted({row["uid"] for row in observed_processes(set(allowed))}),
                "idle": result.uids_idle,
                "uid_fallback_used": result.uid_fallback_used,
            }
        )
    return cases


def prepare_environment_dirs(identity: legacy.Identity) -> None:
    for relative in set(legacy.SANDBOX_SUBDIRS.values()):
        path = identity.work_home / relative
        path.mkdir(parents=True, exist_ok=True)
    legacy.make_owned_tree(
        identity.work_home, uid=identity.uid, gid=identity.gid
    )


def prepare_protected(base: Path) -> tuple[Path, Path, Path, list, str]:
    protected = base / "protected"
    protected.mkdir(mode=0o777)
    manifest = protected / "manifest.json"
    manifest.write_bytes(PROTECTED_MANIFEST)
    # This control is deliberately writable by UNIX permissions.  The sandbox
    # must still deny it, proving the profile rather than the file mode.
    control = protected / "control.bin"
    control.write_bytes(b"synthetic-control\n")
    for path, mode in (
        (protected, 0o777),
        (manifest, 0o644),
        (control, 0o666),
    ):
        os.chown(path, 0, 0)
        os.chmod(path, mode)
    before = legacy.snapshot([protected])
    return protected, manifest, control, before, sha256_file(manifest)


def cleanup(
    *,
    identities: list[legacy.Identity],
    journal: legacy.CleanupJournal | None,
    base: Path | None,
    outside: Path | None,
    report: dict,
) -> list[str]:
    errors: list[str] = []
    account_errors: list[str] = []
    uids = {identity.uid for identity in identities}
    fallback_users = [] if identities or journal is None else list(journal.users)
    if not identities and journal is not None:
        uids.update(uid for _, uid in journal.users)
    leftovers_before: list[dict] = []
    survivors: list[dict] = []
    try:
        leftovers_before = active_rows(observed_processes(uids))
        if leftovers_before:
            kill_rows(leftovers_before, uids)
        survivors = wait_for_uids_idle(uids, seconds=5.0)
        if survivors:
            errors.append("synthetic processes survived final teardown")
    except (
        legacy.GuardFailed,
        legacy.IsolationUnavailable,
        OSError,
        subprocess.SubprocessError,
    ) as exc:
        errors.append(f"process teardown: {type(exc).__name__}")
    users = (
        [(identity.name, identity.uid) for identity in identities]
        if identities
        else fallback_users
    )
    for name, uid in reversed(users):
        try:
            import pwd

            entry = pwd.getpwnam(name)
            if entry.pw_uid != uid:
                account_errors.append(f"{name}: uid changed before deletion")
        except KeyError:
            account_errors.append(f"{name}: account disappeared before deletion")
        except OSError:
            account_errors.append(f"{name}: account lookup failed before deletion")
        try:
            legacy.cleanup_identity_name(name)
        except Exception as exc:  # noqa: BLE001 - every cleanup failure is reported
            account_errors.append(f"delete {name}: {type(exc).__name__}")
    for name, uid in reversed(users):
        try:
            legacy.verify_identity_absent(name, uid)
        except Exception as exc:  # noqa: BLE001
            account_errors.append(f"verify deletion of {name}: {type(exc).__name__}")
    errors.extend(account_errors)
    for label, path in (("outside", outside), ("base", base)):
        try:
            if path is not None and path.exists():
                shutil.rmtree(path)
        except OSError as exc:
            errors.append(f"remove synthetic {label}: {type(exc).__name__}")
    report["cleanup"] = {
        "users": [
            {"name": name, "uid": uid} for name, uid in users
        ],
        "absent_by_name_and_uid": not account_errors,
        "outside_removed": outside is None or not outside.exists(),
        "base_removed": base is None or not base.exists(),
        "leftovers_before_teardown": summarize_processes(
            leftovers_before, include_stat=True
        ),
        "survivors_after_teardown": summarize_processes(
            survivors, include_stat=True
        ),
        "errors": errors,
    }
    return errors


def write_report(path: Path | None, report: dict) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    if len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        raise legacy.GuardFailed("the preflight report exceeded its bounded limit")
    print(text)
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        os.chmod(path, 0o644)


def new_report() -> dict:
    return {
        "schema": 1,
        "kind": "d1-runner-preflight",
        "started_at": timestamp(),
        "finished_at": None,
        "status": "running",
        "stage": "launch",
        "reason": "",
        "provenance": {},
        "cold_start": {},
        "toolchain": {},
        "fixture": {},
        "sandbox": {},
        "network": {},
        "cases": [],
        "process_observer": {
            "context": "trusted root parent, distinct from both synthetic UIDs",
            "checks": [],
        },
        "protected": {},
        "cleanup": {},
        "cancellation": CANCELLATION,
        "alloto_dependency_closure": CLOSURE,
        "limits": [
            "synthetic two-package Rust fixture only",
            "no Alloto candidate commit, CLI, app, or full dependency closure",
            "Actions cancellation is unproved and not simulated",
            "no external deployment, credentials, runtime service, or real user paths",
        ],
    }


def finish(report: dict, path: Path | None) -> None:
    report["finished_at"] = timestamp()
    write_report(path, report)


def main(
    argv: list[str] | None = None,
    *,
    platform: str | None = None,
    euid: int | None = None,
    environ: dict[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Prove the trusted synthetic hosted macOS runner boundary."
    )
    parser.add_argument("--report", type=Path, default=None)
    parser.add_argument("--_connect", type=int, help=argparse.SUPPRESS)
    parser.add_argument("--_result", help=argparse.SUPPRESS)
    parser.add_argument("--_outside", help=argparse.SUPPRESS)
    parser.add_argument("--_probe", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    if args._connect is not None:
        return connect_main(args._connect, args._result)
    if args._outside is not None:
        return outside_main(args._outside)
    if args._probe is not None:
        return probe_main(args._probe)

    platform = platform or sys.platform
    euid = os.geteuid() if euid is None else euid
    environ = dict(os.environ) if environ is None else environ
    report = new_report()
    report_path = args.report
    try:
        provenance = validate_trusted_launch(environ, platform=platform, euid=euid)
    except legacy.IsolationUnavailable as exc:
        report.update(status="refused", stage="launch", reason=str(exc))
        report["provenance"] = {"candidate_code_executed": False}
        finish(report, report_path)
        return EXIT_ISOLATION_UNAVAILABLE

    report["provenance"] = provenance
    report["stage"] = "preflight"
    base: Path | None = None
    outside: Path | None = None
    protected = None
    before = None
    manifest = None
    manifest_hash = ""
    identities: list[legacy.Identity] = []
    command_rc = EXIT_GUARD_FAILED
    try:
        if not SANDBOX_EXEC.is_file():
            raise legacy.IsolationUnavailable("the OS sandbox launcher is missing")
        sandbox_info = legacy.require_ordinary(SANDBOX_EXEC, kind="file", uid=0)
        if sandbox_info.st_mode & 0o022:
            raise legacy.IsolationUnavailable("the OS sandbox launcher is writable")

        parent = legacy.canonical_existing(BASE_PARENT, kind="dir")
        parent_info = parent.lstat()
        if parent_info.st_uid not in (0, euid) or (
            parent_info.st_mode & 0o022 and not parent_info.st_mode & stat.S_ISVTX
        ):
            raise legacy.IsolationUnavailable("unsafe synthetic base parent")

        fixtures = legacy.canonical_existing(
            HERE / "fixtures" / "preflight", kind="dir"
        )
        report["fixture"]["source_hashes"] = verify_fixture_sources(fixtures)

        base = Path(tempfile.mkdtemp(prefix="alloto-runner-preflight-", dir=parent))
        os.chmod(base, 0o711)
        outside = Path(
            tempfile.mkdtemp(prefix="alloto-preflight-outside-", dir=parent)
        )
        os.chmod(outside, 0o777)
        (outside / "shared.bin").write_bytes(b"synthetic-outside-before\n")
        os.chown(outside / "shared.bin", 0, 0)
        os.chmod(outside / "shared.bin", 0o666)
        report["cold_start"] = {
            "base": "fresh /private/var/tmp directory",
            "cache_action": False,
            "cargo_home": "fresh synthetic directory",
            "rustup_home": "fresh synthetic directory",
            "launcher_root": "separate root-owned synthetic launcher directory",
            "network_preparation": (
                "trusted pinned rustup installer, official channel/distribution "
                "archive, and reviewed fixture resolution; no candidate-controlled input"
            ),
            "outside_tree": "synthetic world-writable sibling outside the sandbox tree",
        }

        prep = base / "prep"
        toolchain_root = base / "toolchain"
        launcher_root = toolchain_root / "launcher"
        rustup_home = toolchain_root / "rustup-home"
        cargo_cache = base / "cargo"
        build_work = base / "build" / "home"
        build_tmp = build_work / "tmp"
        for path in (
            prep,
            toolchain_root,
            launcher_root,
            rustup_home,
            cargo_cache,
            build_work,
            build_tmp,
        ):
            path.mkdir(parents=True, exist_ok=True)
        os.chmod(toolchain_root, 0o755)
        os.chmod(launcher_root, 0o755)
        journal = legacy.CleanupJournal()
        journal.add_path(base)
        build, test = legacy.prepare_identities(base, journal)
        identities = [build, test]
        for path in (prep, build_work, build_tmp):
            legacy.make_owned_tree(path, uid=build.uid, gid=build.gid)
        prepare_environment_dirs(build)
        prepare_environment_dirs(test)
        for path in (cargo_cache, rustup_home):
            legacy.make_owned_tree(path, uid=build.uid, gid=build.gid)
        test_home = test.work_home
        legacy.make_owned_tree(test_home, uid=test.uid, gid=test.gid)
        harness = write_harness_copy(base)
        report["stage"] = "toolchain"

        toolchain = install_toolchain(
            build=build,
            base=base,
            rustup_home=rustup_home,
            launcher_root=launcher_root,
            cargo_home=cargo_cache,
            report=report,
        )
        toolchain_bin = toolchain["toolchain_bin"]
        assert_absent(cargo_cache / "registry")
        report["cold_start"]["cargo_home_empty_before_prepare"] = True
        report["cold_start"]["rustup_home_empty_before_prepare"] = True
        report["cold_start"]["cargo_registry_absent_after_toolchain"] = True

        report["stage"] = "fixture"
        git_bin = resolve_tool(shutil.which("git") or "/usr/bin/git")
        git_repo = base / "fixture" / "git-dep"
        git_repo.parent.mkdir(mode=0o700, exist_ok=True)
        os.chown(git_repo.parent, build.uid, build.gid)
        os.chmod(git_repo.parent, 0o700)
        prep_env = legacy.isolated_environment(build.work_home, user=build.name)
        prep_env["PATH"] = f"{toolchain_bin}:{TRUSTED_PATH}"
        git_info = initialize_git_fixture(
            source=fixtures / "git-dep",
            destination=git_repo,
            git_bin=git_bin,
            identity=build,
            env=prep_env,
            base=base,
        )
        report["fixture"]["git"] = git_info

        source = base / "fixture" / "src"
        source.mkdir(mode=0o700)
        os.chown(source, build.uid, build.gid)
        (source / "src").mkdir(mode=0o700)
        os.chown(source / "src", build.uid, build.gid)
        git_url = git_repo.as_uri()
        cargo_template = fixtures / "Cargo.toml.in"
        generated_cargo = render_fixture(
            template=cargo_template,
            git_url=git_url,
            destination=source / "Cargo.toml",
        )
        shutil.copy2(fixtures / "src" / "main.rs", source / "src" / "main.rs")
        os.chmod(source / "src" / "main.rs", 0o644)
        legacy.make_owned_tree(source, uid=build.uid, gid=build.gid)
        legacy.make_owned_tree(git_repo, uid=build.uid, gid=build.gid)
        report["fixture"]["rendered_cargo_sha256"] = generated_cargo

        target_dir = base / "fixture" / "target"
        target_dir.mkdir(mode=0o700)
        os.chown(target_dir, build.uid, build.gid)
        lock_path = source / "Cargo.lock"
        rendered_lock = render_lock(
            template=fixtures / "Cargo.lock.in",
            git_url=git_url,
            destination=lock_path,
        )
        lock_before_fetch = verify_lock_document(
            legacy.read_bounded_text(lock_path, max_bytes=MAX_PREP_OUTPUT_BYTES),
            git_url=git_url,
        )
        # The exact reviewed lock is immutable before any fetch.  The source
        # directory remains writable for Cargo's own target bookkeeping, but
        # the lock bytes are root-owned and read-only.
        os.chown(lock_path, 0, 0)
        os.chmod(lock_path, 0o444)
        report["fixture"]["lock"] = lock_before_fetch
        report["fixture"]["lock_frozen_before_fetch"] = True
        report["fixture"]["lock_sha256_before_fetch"] = rendered_lock
        source_entries_before_fetch = tree_entries(source)

        network_env = cargo_environments(
            build=build,
            cargo_home=cargo_cache,
            rustup_home=rustup_home,
            target_dir=target_dir,
            toolchain_bin=toolchain_bin,
            offline=False,
        )
        fetch = run_process_group(
            label="cargo-fetch",
            identity=build,
            argv=[toolchain["cargo"], "fetch", "--locked"],
            env=network_env,
            cwd=source,
            profile=None,
            destination=base / "prep" / "cargo-fetch.log",
            max_bytes=MAX_PREP_OUTPUT_BYTES,
            timeout=PREP_TIMEOUT_SECONDS,
            allowed_uids=[build.uid],
        )
        if (
            fetch.exit_code != 0
            or fetch.timed_out
            or fetch.overflowed
            or fetch.uid_fallback_used
            or not fetch.group_cleared
            or not fetch.uids_idle
        ):
            raise legacy.GuardFailed("cargo could not fetch the pinned fixtures")
        report["fixture"]["fetch_teardown"] = fetch.teardown
        lock_after_fetch = sha256_file(lock_path)
        if lock_after_fetch != rendered_lock:
            raise legacy.GuardFailed("the frozen lock changed during fetch")
        verify_lock_document(
            legacy.read_bounded_text(lock_path, max_bytes=MAX_PREP_OUTPUT_BYTES),
            git_url=git_url,
        )
        report["fixture"]["lock_sha256_after_fetch"] = lock_after_fetch
        if tree_entries(source) != source_entries_before_fetch:
            raise legacy.GuardFailed("cargo fetch changed the frozen fixture source tree")
        report["fixture"]["registry"] = verify_fetched_registry(cargo_cache)
        after_fetch = sha256_file(source / "src" / "main.rs")
        if after_fetch != FIXTURE_MAIN_SHA256:
            raise legacy.GuardFailed("fixture main changed during preparation")
        if sha256_file(source / "Cargo.toml") != generated_cargo:
            raise legacy.GuardFailed("rendered fixture manifest changed during preparation")

        # Freeze the reviewed manifest, lockfile, source and local Git object
        # store before the offline build.  The build may only write its target.
        for frozen in (source, git_repo):
            legacy.make_owned_tree(
                frozen, uid=0, gid=0, dir_mode=0o555, file_mode=0o444
            )
        source_before = {
            "Cargo.toml": sha256_file(source / "Cargo.toml"),
            "Cargo.lock": sha256_file(lock_path),
            "src/main.rs": sha256_file(source / "src" / "main.rs"),
        }
        if source_before["Cargo.lock"] != rendered_lock:
            raise legacy.GuardFailed("the reviewed lock changed before offline compile")

        protected, manifest, protected_control, before, manifest_hash = prepare_protected(base)
        profile = base / "preflight.sb"
        profile.write_text(
            sandbox_profile(writable_root=base, protected_root=protected),
            encoding="utf-8",
        )
        os.chown(profile, 0, 0)
        os.chmod(profile, 0o444)
        report["sandbox"] = {
            "profile_sha256": sha256_file(profile),
            "network": "OS deny-all plus a real reachable loopback control",
            "writes": "deny-all, then only the disposable synthetic tree and null/random devices",
            "reads": "real /Users and /private/var/folders denied",
            "protected_manifest_sha256": manifest_hash,
        }

        loopback_listener, loopback_thread, loopback = start_loopback_control()
        outputs = base / "outputs"
        outputs.mkdir(mode=0o700)
        os.chown(outputs, 0, 0)
        os.chmod(outputs, 0o700)
        if outside is None:
            raise legacy.GuardFailed("the synthetic outside tree is missing")
        outside_info = run_outside_control(
            test=test,
            harness=harness,
            outside=outside,
            outputs=outputs,
        )
        report["outside"] = outside_info
        report["network"] = run_network_controls(
            test=test,
            harness=harness,
            profile=profile,
            outputs=outputs,
            listener_port=loopback["port"],
            report_state=loopback["state"],
        )

        probe_spec = {
            "scratch": str(test.work_home / "scratch-probe.bin"),
            "protected_read": str(protected_control),
            "protected_write": str(protected_control),
            "protected_fresh": str(protected / "should-not-exist"),
            "outside_write": str(outside / "shared.bin"),
            "outside_fresh": str(outside / "probe-fresh.bin"),
            "port": loopback["port"],
            "result": str(test.work_home / "probe-result.json"),
        }
        probe_env = legacy.isolated_environment(test.work_home, user=test.name)
        probe = run_process_group(
            label="sandbox-probe",
            identity=test,
            argv=[
                "/usr/bin/python3",
                "-I",
                "-B",
                "-S",
                harness,
                "--_probe",
                json.dumps(probe_spec),
            ],
            env=probe_env,
            cwd=test.work_home,
            profile=profile,
            destination=outputs / "probe.log",
            max_bytes=MAX_CASE_OUTPUT_BYTES,
            timeout=CASE_TIMEOUT_SECONDS,
            allowed_uids=[test.uid],
        )
        probe_text = legacy.read_bounded_text(
            test.work_home / "probe-result.json", max_bytes=MAX_CASE_OUTPUT_BYTES
        )
        if (
            probe.exit_code != 0
            or not probe_text.strip()
            or probe.uid_fallback_used
            or not probe.group_cleared
            or not probe.uids_idle
        ):
            raise legacy.GuardFailed("sandbox probe did not run")
        observed = json.loads(probe_text)
        verify_probe(
            observed,
            {
                "scratch_write": "allowed",
                "protected_read": "denied",
                "protected_write": "denied",
                "protected_fresh": "denied",
                "outside_write": "denied",
                "outside_fresh": "denied",
                "network_connect": "denied",
            },
        )
        report["sandbox"]["probe"] = observed
        report["sandbox"]["probe_teardown"] = probe.teardown
        if sha256_file(outside / "shared.bin") != outside_info["shared_sha256"]:
            raise legacy.GuardFailed(
                "the sandboxed probe changed the outside synthetic file"
            )
        if (outside / "probe-fresh.bin").exists():
            raise legacy.GuardFailed(
                "the sandboxed probe created a file outside the sandbox tree"
            )
        report["outside"]["sandboxed_write"] = "denied"
        report["outside"]["sandboxed_fresh"] = "denied"
        report["outside"]["shared_unchanged"] = True
        if loopback["state"]["accepted"] != 1:
            raise legacy.GuardFailed(
                "the sandboxed boundary probe reached the live loopback control"
            )
        stop_loopback_control(loopback_listener, loopback_thread, loopback)

        frozen_hashes = {
            "Cargo.toml": sha256_file(source / "Cargo.toml"),
            "Cargo.lock": sha256_file(lock_path),
            "src/main.rs": sha256_file(source / "src" / "main.rs"),
        }
        if frozen_hashes != source_before:
            raise legacy.GuardFailed("the frozen fixture source changed before compile")
        verify_lock_document(
            legacy.read_bounded_text(lock_path, max_bytes=MAX_PREP_OUTPUT_BYTES),
            git_url=git_url,
        )
        report["fixture"]["lock_sha256_before_compile"] = frozen_hashes["Cargo.lock"]
        report["fixture"]["lock_reverified_before_compile"] = True

        report["stage"] = "offline-build"
        offline_env = cargo_environments(
            build=build,
            cargo_home=cargo_cache,
            rustup_home=rustup_home,
            target_dir=target_dir,
            toolchain_bin=toolchain_bin,
            offline=True,
        )
        build_result = run_process_group(
            label="cargo-build-offline",
            identity=build,
            argv=[toolchain["cargo"], "build", "--locked", "--offline"],
            env=offline_env,
            cwd=source,
            profile=profile,
            destination=outputs / "cargo-build.txt",
            max_bytes=MAX_BUILD_OUTPUT_BYTES,
            timeout=BUILD_TIMEOUT_SECONDS,
            allowed_uids=[build.uid],
        )
        report["cases"].append(build_result.to_json())
        report["process_observer"]["checks"].append(
            {
                "label": build_result.label,
                "trusted_context_uid": os.geteuid(),
                "idle": build_result.uids_idle,
                "uid_fallback_used": build_result.uid_fallback_used,
            }
        )
        if (
            build_result.exit_code != 0
            or build_result.timed_out
            or build_result.overflowed
            or build_result.uid_fallback_used
            or not build_result.group_cleared
            or not build_result.uids_idle
        ):
            raise legacy.GuardFailed("the offline locked build failed")
        test_result = run_process_group(
            label="cargo-test-offline",
            identity=build,
            argv=[toolchain["cargo"], "test", "--locked", "--offline"],
            env=offline_env,
            cwd=source,
            profile=profile,
            destination=outputs / "cargo-test.txt",
            max_bytes=MAX_TEST_OUTPUT_BYTES,
            timeout=BUILD_TIMEOUT_SECONDS,
            allowed_uids=[build.uid],
        )
        report["cases"].append(test_result.to_json())
        report["process_observer"]["checks"].append(
            {
                "label": test_result.label,
                "trusted_context_uid": os.geteuid(),
                "idle": test_result.uids_idle,
                "uid_fallback_used": test_result.uid_fallback_used,
            }
        )
        test_text = legacy.read_bounded_text(
            outputs / "cargo-test.txt", max_bytes=MAX_TEST_OUTPUT_BYTES
        )
        if (
            test_result.exit_code != 0
            or test_result.timed_out
            or test_result.overflowed
            or test_result.uid_fallback_used
            or not test_result.group_cleared
            or not test_result.uids_idle
            or "1 passed; 0 failed" not in test_text
        ):
            raise legacy.GuardFailed("the offline fixture test did not pass")

        source_after = {
            "Cargo.toml": sha256_file(source / "Cargo.toml"),
            "Cargo.lock": sha256_file(source / "Cargo.lock"),
            "src/main.rs": sha256_file(source / "src" / "main.rs"),
        }
        if source_after != source_before:
            raise legacy.GuardFailed("the offline build modified its frozen source")
        report["fixture"]["source_unchanged_by_build"] = True

        built = legacy.canonical_existing(
            target_dir / "debug" / "alloto-preflight-fixture", kind="file"
        )
        staged_dir = base / "staged"
        staged_dir.mkdir(mode=0o711)
        staged = staged_dir / "alloto-preflight-fixture"
        shutil.copy2(built, staged)
        os.chown(staged, 0, 0)
        os.chmod(staged, 0o555)
        report["fixture"]["binary_sha256"] = sha256_file(staged)

        report["stage"] = "process-cases"
        run_cases(
            test=test,
            staged=staged,
            profile=profile,
            outputs=outputs,
            report=report,
        )
        both_idle, both_fallback, both_leftovers = ensure_uids_idle(
            {build.uid, test.uid}, label="post-cases"
        )
        report["process_observer"]["post_cases"] = {
            "trusted_context_uid": os.geteuid(),
            "idle": both_idle,
            "uid_fallback_used": both_fallback,
            "leftovers": summarize_processes(both_leftovers),
        }
        if not both_idle:
            raise legacy.GuardFailed(
                "synthetic processes survived after all process cases"
            )
        if both_fallback:
            raise legacy.GuardFailed(
                "a synthetic process escaped and needed a post-case UID fallback"
            )

        if before is None or protected is None or manifest is None:
            raise legacy.GuardFailed("protected manifest proof was not initialized")
        after = legacy.snapshot([protected])
        changed = legacy.verify_snapshot(before, after)
        after_hash = sha256_file(manifest)
        if changed or after_hash != manifest_hash:
            raise legacy.GuardFailed("the protected manifest changed")
        report["protected"] = {
            "path": "synthetic protected/manifest.json",
            "unchanged": True,
            "sha256": after_hash,
            "changed": changed,
        }

        if sha256_file(staged) != report["fixture"]["binary_sha256"]:
            raise legacy.GuardFailed("the staged fixture binary changed")
        report["process_observer"]["uid_fallback_used"] = any(
            case.get("uid_fallback_used") for case in report["cases"]
        ) or bool(report["process_observer"].get("uid_fallback_used"))

        report["status"] = "passed"
        report["stage"] = "complete"
        report["reason"] = (
            "synthetic runner boundary passed: cold pinned fixture, offline "
            "locked build, denied network with reachable control, and all "
            "four process cases cleared with verified account removal"
        )
        command_rc = EXIT_OK
    except (legacy.IsolationUnavailable, legacy.GuardFailed) as exc:
        report["status"] = "failed"
        report["reason"] = str(exc)
        report["stage"] = report.get("stage", "preflight")
        command_rc = EXIT_GUARD_FAILED
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
        report["status"] = "failed"
        report["reason"] = f"{type(exc).__name__}: {exc}"
        report["stage"] = report.get("stage", "preflight")
        command_rc = EXIT_GUARD_FAILED
    finally:
        if before is not None and protected is not None and manifest is not None:
            try:
                after = legacy.snapshot([protected])
                changed = legacy.verify_snapshot(before, after)
                after_hash = sha256_file(manifest)
                if not report.get("protected"):
                    report["protected"] = {
                        "path": "synthetic protected/manifest.json",
                        "unchanged": not changed and after_hash == manifest_hash,
                        "sha256": after_hash,
                        "changed": changed,
                    }
                if changed or after_hash != manifest_hash:
                    report["status"] = "failed"
                    report["reason"] = "the protected manifest changed"
                    command_rc = EXIT_GUARD_FAILED
            except (OSError, legacy.GuardFailed) as exc:
                report["status"] = "failed"
                report["reason"] = f"protected postcheck failed: {exc}"
                command_rc = EXIT_GUARD_FAILED
        cleanup_journal = journal if 'journal' in locals() else None
        if (
            base is not None
            or outside is not None
            or identities
            or (cleanup_journal is not None and cleanup_journal.users)
        ):
            cleanup_errors = cleanup(
                identities=identities,
                journal=cleanup_journal,
                base=base,
                outside=outside,
                report=report,
            )
            if cleanup_errors:
                report["status"] = "failed"
                report["reason"] = "cleanup failed: " + ", ".join(cleanup_errors)
                command_rc = EXIT_GUARD_FAILED
        finish(report, report_path)
    return command_rc


if __name__ == "__main__":
    raise SystemExit(main())