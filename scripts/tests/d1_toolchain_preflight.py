#!/usr/bin/env python3
"""Minimal hosted Rust toolchain preflight for the Round 4 A first slice.

This is intentionally not the D1 candidate gate.  It proves only that a fixed,
official Rust distribution archive can be downloaded, verified, installed from
those reviewed bytes with the official installer, and used to compile and run a
dependency-free example under native OS network denial.  Every installed
component file is checked against the verified archive before the first
execution, and the report goes directly to the workflow log on stdout.

Pins are carried from the reviewed #36 draft (a289f9a); no candidate commit,
rustup remote, sudo, account creation, dependency closure, publish or deploy is
used.  See scripts/tests/README.md.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import platform as platform_module
import re
import shutil
import socket
import stat
import subprocess
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

EXIT_OK = 0
EXIT_FAILED = 1

REPOSITORY = "alloto-ai/alloto-desktop"
WORKFLOW_FILE = "d1-toolchain-preflight.yml"
CHECK_NAME = "toolchain-preflight"
REQUIRED_REF = "refs/heads/main"
REQUIRED_EVENT = "workflow_dispatch"
WORKFLOW_REF = (
    f"{REPOSITORY}/.github/workflows/{WORKFLOW_FILE}@{REQUIRED_REF}"
)
APPROVED_RUNNER = "macos-15"

# These exact pins are carried from the reviewed #36 draft (a289f9a).  The
# channel manifest is independently checked for the same version, commit and
# archive URL/hash before the archive is accepted.
RUST_VERSION = "1.100.1"
HOST_TRIPLE = "aarch64-apple-darwin"
RUSTC_COMMIT = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf"
CARGO_COMMIT = "3acc79c0c841844675bc53a605922dbfc441e750"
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
REQUIRED_COMPONENTS = (
    "rustc",
    f"rust-std-{HOST_TRIPLE}",
    "cargo",
)
MAX_CHANNEL_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_INSTALL_OUTPUT = 2 * 1024 * 1024
MAX_BUILD_OUTPUT = 8 * 1024 * 1024
MAX_EXAMPLE_OUTPUT = 1024 * 1024
MAX_REPORT_BYTES = 256 * 1024

EXAMPLE_NAME = "alloto-toolchain-preflight-example"
EXAMPLE_MARKER = "toolchain-preflight-example-ok"
EXAMPLE_FILES = {
    "Cargo.toml": (
        "609484a20f6de1480a5814a9a6dc2ad8b010edaabf00d0a63ea7e4284f686e0b"
    ),
    "Cargo.lock": (
        "4585865de1111e3e61e55cbd7c576ac223b46a7b6ab7a4307a17c380418996a3"
    ),
    "src/main.rs": (
        "664fb7fe8f41dd23c4c88a208b8c63c90e19d4bd67c466cacf6a9b22ed3e1e93"
    ),
}

SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
# Use Darwin's physical system path; never resolve links in the installed path.
TEMP_PARENT = Path("/private/var/tmp")
TRUSTED_PATH = "/usr/bin:/bin:/usr/sbin:/sbin"


class PreflightError(RuntimeError):
    """A required prerequisite or proof failed."""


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


def require(condition: bool, message: str) -> None:
    if not condition:
        raise PreflightError(message)


def read_bounded(path: Path, *, max_bytes: int) -> str:
    data = path.read_bytes()
    require(len(data) <= max_bytes, f"{path.name} exceeded its bound")
    return data.decode("utf-8", "replace")


def validate_launch(
    environ: dict[str, str],
    *,
    system: str,
    machine: str,
    euid: int,
) -> dict:
    require(system == "Darwin", f"{system}: this preflight is macOS-only")
    require(euid != 0, "this preflight must not run as root or through sudo")
    require(machine == "arm64", f"{machine}: expected an arm64 hosted runner")
    required = {
        "GITHUB_ACTIONS": "true",
        "GITHUB_EVENT_NAME": REQUIRED_EVENT,
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_REF": REQUIRED_REF,
        "GITHUB_WORKFLOW_REF": WORKFLOW_REF,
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
        "github_sha": workflow_sha,
        "runner_environment": "github-hosted",
        "runner_os": "macOS",
        "runner_arch": "ARM64",
        "approved_runner": APPROVED_RUNNER,
        "machine": machine,
        "candidate_sha": None,
        "candidate_code_executed": False,
    }


def download_pinned_file(
    *,
    url: str,
    expected_sha256: str,
    destination: Path,
    max_bytes: int,
    mode: int,
    label: str,
) -> dict:
    require(
        not destination.exists(),
        f"the pinned {label} destination already exists",
    )
    destination.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    total = 0
    request = urllib.request.Request(
        url, headers={"User-Agent": "alloto-toolchain-preflight/1"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        response = opener.open(request, timeout=300)
    except (urllib.error.URLError, OSError) as exc:
        raise PreflightError(f"could not download the pinned {label}") from exc
    try:
        with open(destination, "xb") as handle:
            while True:
                chunk = response.read(64 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                require(
                    total <= max_bytes,
                    f"the pinned {label} exceeded its bound",
                )
                digest.update(chunk)
                handle.write(chunk)
    finally:
        response.close()
    actual = digest.hexdigest()
    require(
        actual == expected_sha256,
        f"the downloaded {label} does not match its reviewed hash",
    )
    os.chmod(destination, mode)
    return {
        "label": label,
        "url": url,
        "sha256": actual,
        "bytes": total,
    }


def verify_channel_metadata(text: str) -> dict:
    require(
        'version = "1.100.1 (20ddd0171 2026-11-25)"' in text,
        "channel manifest does not bind the reviewed rust release",
    )
    require(
        f'git_commit_hash = "{RUSTC_COMMIT}"' in text,
        "channel manifest does not bind the reviewed rustc commit",
    )
    match = re.search(
        r"^\[pkg\.rust\.target\." + re.escape(HOST_TRIPLE) + r"\]\n"
        r"(.*?)(?=^\[|\Z)",
        text,
        re.MULTILINE | re.DOTALL,
    )
    require(
        match is not None,
        "channel manifest has no rust package for the reviewed host",
    )
    section = match.group(1)
    require(
        f'xz_url = "{RUST_ARCHIVE_URL}"' in section,
        "channel manifest does not bind the reviewed archive URL",
    )
    require(
        f'xz_hash = "{RUST_ARCHIVE_SHA256}"' in section,
        "channel manifest does not bind the reviewed archive hash",
    )
    return {
        "version": RUST_VERSION,
        "rustc_commit": RUSTC_COMMIT,
        "cargo_commit": CARGO_COMMIT,
        "host": HOST_TRIPLE,
        "archive_url": RUST_ARCHIVE_URL,
        "archive_sha256": RUST_ARCHIVE_SHA256,
    }


def archive_metadata(archive: Path) -> dict:
    top = f"rust-{RUST_VERSION}-{HOST_TRIPLE}"
    allowed = {
        "install.sh",
        "components",
        "rust-installer-version",
        "rustc",
        "cargo",
        f"rust-std-{HOST_TRIPLE}",
    }
    selected_names: set[str] = set()
    components_text = ""
    installer_version = ""
    manifests: dict[str, str] = {}
    component_hashes: dict[str, dict[str, str]] = {
        component: {} for component in REQUIRED_COMPONENTS
    }
    try:
        with tarfile.open(archive, mode="r:xz") as bundle:
            for member in bundle:
                name = PurePosixPath(member.name)
                require(
                    not name.is_absolute() and ".." not in name.parts,
                    "archive member has an unsafe path",
                )
                require(
                    not member.issym() and not member.islnk(),
                    "archive contains a link; this preflight refuses links",
                )
                require(
                    member.isfile() or member.isdir(),
                    "archive contains a non-file, non-directory member",
                )
                require(
                    member.name == top or member.name.startswith(top + "/"),
                    "archive member is outside the reviewed top-level directory",
                )
                if member.name == top or (
                    len(name.parts) > 1 and name.parts[1] in allowed
                ):
                    selected_names.add(member.name)
                if member.name == f"{top}/components":
                    raw = bundle.extractfile(member)
                    require(raw is not None, "archive components file is unreadable")
                    components_text = raw.read().decode("utf-8", "replace")
                if member.name == f"{top}/rust-installer-version":
                    raw = bundle.extractfile(member)
                    require(
                        raw is not None,
                        "archive rust-installer-version is unreadable",
                    )
                    installer_version = raw.read().decode("utf-8", "replace").strip()
                for component in REQUIRED_COMPONENTS:
                    prefix = f"{top}/{component}/"
                    if not member.name.startswith(prefix) or not member.isfile():
                        continue
                    relative = member.name[len(prefix):]
                    if relative == "manifest.in":
                        raw = bundle.extractfile(member)
                        require(
                            raw is not None,
                            f"archive {component} manifest is unreadable",
                        )
                        manifests[component] = raw.read().decode(
                            "utf-8", "replace"
                        )
                        continue
                    raw = bundle.extractfile(member)
                    require(raw is not None, f"archive {component} file is unreadable")
                    digest = hashlib.sha256()
                    while True:
                        chunk = raw.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                    component_hashes[component][relative] = digest.hexdigest()
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise PreflightError(
            f"could not inspect the verified archive: {type(exc).__name__}"
        ) from exc

    component_set = set(components_text.split())
    require(
        set(REQUIRED_COMPONENTS).issubset(component_set),
        "archive components do not include the reviewed rustc/cargo/std set",
    )
    require(installer_version != "", "archive installer version is empty")
    require(
        f"{top}/install.sh" in selected_names,
        "archive official installer is missing",
    )

    expected_files: dict[str, str] = {}
    expected_components: dict[str, list[str]] = {}
    for component in REQUIRED_COMPONENTS:
        manifest = manifests.get(component, "")
        require(manifest != "", f"archive {component} manifest is missing")
        manifest_paths: list[str] = []
        for line in manifest.splitlines():
            line = line.strip()
            if not line:
                continue
            require(
                line.startswith("file:"),
                f"archive {component} manifest has an unsupported directive",
            )
            relative = line[len("file:"):]
            path = PurePosixPath(relative)
            require(
                relative != ""
                and not path.is_absolute()
                and ".." not in path.parts,
                f"archive {component} manifest has an unsafe path",
            )
            require(
                relative not in manifest_paths,
                f"archive {component} manifest has a duplicate path",
            )
            manifest_paths.append(relative)
        archive_paths = set(component_hashes[component])
        require(
            set(manifest_paths) == archive_paths,
            f"archive {component} files do not match its manifest",
        )
        for relative in manifest_paths:
            require(
                relative not in expected_files,
                "archive components collide on an installed path",
            )
            expected_files[relative] = component_hashes[component][relative]
        expected_components[component] = sorted(manifest_paths)

    for binary in ("bin/rustc", "bin/cargo"):
        require(binary in expected_files, f"archive is missing {binary}")
    return {
        "top": top,
        "selected_names": selected_names,
        "components": sorted(component_set),
        "required_components": list(REQUIRED_COMPONENTS),
        "expected_components": expected_components,
        "installer_version": installer_version,
        "expected_files": expected_files,
        "expected_file_count": len(expected_files),
        "expected_tree_sha256": tree_sha256(expected_files),
        "binary_sha256": {
            "rustc": expected_files["bin/rustc"],
            "cargo": expected_files["bin/cargo"],
        },
    }


def tree_sha256(files: dict[str, str]) -> str:
    digest = hashlib.sha256()
    for relative in sorted(files):
        digest.update(relative.encode("utf-8"))
        digest.update(b"\0")
        digest.update(files[relative].encode("ascii"))
        digest.update(b"\n")
    return digest.hexdigest()


@contextmanager
def directory_fd(path: Path, *, parent_fd: int | None = None, system_temp: bool = False):
    require(
        path.anchor == ("/" if parent_fd is None else "") and ".." not in path.parts,
        f"unsafe directory path: {path}",
    )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags) if parent_fd is None else os.dup(parent_fd)
    try:
        if system_temp:
            root = os.fstat(fd)
            require(root.st_uid == 0 and not root.st_mode & 0o022, "untrusted system root")
        parts = path.parts[1:] if parent_fd is None else path.parts
        for index, part in enumerate(parts):
            try:
                child = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise PreflightError(f"missing, linked or invalid directory: {path}") from exc
            os.close(fd)
            fd = child
            if system_temp:
                info = os.fstat(fd)
                # Darwin's system temp permits creation, but not moves by other users.
                sticky_leaf = index == len(parts) - 1 and info.st_mode & stat.S_ISVTX
                require(
                    info.st_uid == 0 and (sticky_leaf or not info.st_mode & 0o022),
                    f"untrusted system temp ancestry: {path}",
                )
        yield fd
    finally:
        os.close(fd)


def installed_inventory(fd: int, base: Path = Path()) -> set[str]:
    files: set[str] = set()
    for name in sorted(os.listdir(fd)):
        path = base / name
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        if stat.S_ISDIR(info.st_mode):
            with directory_fd(Path(name), parent_fd=fd) as child:
                files.update(installed_inventory(child, path))
        else:
            require(
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                f"installed path is linked or not a regular file: {path}",
            )
            files.add(path.as_posix())
    return files


@contextmanager
def installed_file(prefix_fd: int, relative: str):
    path = Path(relative)
    with directory_fd(path.parent, parent_fd=prefix_fd) as fd:
        file_fd = os.open(
            path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd
        )
        try:
            info = os.fstat(file_fd)
            require(
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                f"installed path is linked or not a regular file: {relative}",
            )
            with os.fdopen(file_fd, "rb", closefd=False) as handle:
                yield handle
        finally:
            os.close(file_fd)


def verify_installed_tree(
    toolchain: Path,
    *,
    expected_files: dict[str, str],
    required_components: tuple[str, ...],
) -> dict:
    components_relative = "lib/rustlib/components"
    installed: dict[str, str] = {}
    with directory_fd(toolchain) as prefix_fd:
        # Finish the no-follow inventory before opening any installed file.
        files = installed_inventory(prefix_fd)
        for relative in expected_files:
            require(relative in files, f"installed component file is missing: {relative}")
        require(components_relative in files, "installed component list is missing")

        for relative_dir in (
            "bin", f"lib/rustlib/{HOST_TRIPLE}/bin", f"lib/rustlib/{HOST_TRIPLE}/lib",
        ):
            require(relative_dir not in files, f"{relative_dir} is not a directory")
            require(
                {p for p in files if p.startswith(relative_dir + "/")}
                == {p for p in expected_files if p.startswith(relative_dir + "/")},
                f"unexpected installed files in {relative_dir}",
            )
        # The installer also writes bookkeeping under lib/rustlib, not payload files.
        require(
            {p for p in files if PurePosixPath(p).parent == PurePosixPath("lib")}
            == {p for p in expected_files if PurePosixPath(p).parent == PurePosixPath("lib")},
            "unexpected installed files in lib",
        )

        with installed_file(prefix_fd, components_relative) as handle:
            component_bytes = handle.read(4097)
        require(len(component_bytes) <= 4096, "components exceeded its bound")
        component_lines = [
            line.strip() for line in component_bytes.decode("utf-8", "replace").splitlines()
            if line.strip()
        ]
        require(
            len(component_lines) == len(set(component_lines)),
            "installed component list contains duplicates",
        )
        require(
            set(component_lines) == set(required_components),
            "installed component list differs from the reviewed set",
        )
        for relative, expected in expected_files.items():
            with installed_file(prefix_fd, relative) as handle:
                actual = sha256_stream(handle)
            require(actual == expected, f"installed component file changed: {relative}")
            installed[relative] = actual
    tree = tree_sha256(installed)
    require(
        tree == tree_sha256(expected_files),
        "installed component tree hash changed",
    )

    return {
        "file_count": len(installed),
        "tree_sha256": tree,
        "component_list": component_lines,
        "binary_sha256": {
            "rustc": installed["bin/rustc"],
            "cargo": installed["bin/cargo"],
        },
    }

def extract_selected(archive: Path, *, destination: Path, metadata: dict) -> None:
    require(not destination.exists(), "extraction destination already exists")
    destination.mkdir(mode=0o700)
    selected = metadata["selected_names"]
    try:
        with tarfile.open(archive, mode="r:xz") as bundle:
            members = [member for member in bundle if member.name in selected]
            require(
                len(members) == len(selected),
                "archive selection changed between verification and extraction",
            )
            bundle.extractall(path=destination, members=members)
    except (OSError, tarfile.TarError, EOFError) as exc:
        raise PreflightError(
            f"could not extract the verified archive: {type(exc).__name__}"
        ) from exc


def prepare_temp_layout(temp: Path) -> Path:
    require(temp.is_dir(), "synthetic temp root is missing")
    for name in ("home", "tmp", "downloads"):
        (temp / name).mkdir(mode=0o700)
    return temp / "dist"


def clean_environment(temp: Path) -> dict[str, str]:
    return {
        "PATH": TRUSTED_PATH,
        "HOME": str(temp / "home"),
        "TMPDIR": str(temp / "tmp"),
        "LANG": "C",
        "LC_ALL": "C",
        "PYTHONDONTWRITEBYTECODE": "1",
    }


def run_process(
    argv: list[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
) -> subprocess.CompletedProcess:
    try:
        return subprocess.run(
            [str(argument) for argument in argv],
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise PreflightError(f"command timed out: {Path(str(argv[0])).name}") from exc


def run_checked(
    argv: list[str | Path],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    label: str,
    max_output: int,
) -> subprocess.CompletedProcess:
    result = run_process(argv, cwd=cwd, env=env, timeout=timeout)
    combined = result.stdout + result.stderr
    require(
        len(combined) <= max_output,
        f"{label} output exceeded its bound",
    )
    if result.returncode != 0:
        tail = combined[-800:].strip()
        raise PreflightError(f"{label} failed (exit {result.returncode}): {tail}")
    return result


def sandbox_profile(temp: Path) -> str:
    root = str(temp).replace("\\", "\\\\").replace('"', '\\"')
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny file-write*)",
        f'(allow file-write* (subpath "{root}"))',
        '(allow file-write* (literal "/dev/null") (literal "/dev/urandom") '
        '(literal "/dev/random"))',
        '(deny file-read* (subpath "/Users"))',
        f'(allow file-read* (subpath "{root}"))',
    ]
    return "\n".join(lines) + "\n"


def start_loopback() -> tuple[socket.socket, threading.Thread, dict]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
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
    return listener, thread, {"port": listener.getsockname()[1], "state": state,
                              "connections": connections}


def stop_loopback(listener: socket.socket, thread: threading.Thread, control: dict) -> None:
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


def permission_denial_errno(text: str) -> int | None:
    match = re.fullmatch(r"denied:(\d+)", text.strip())
    if match is None:
        return None
    value = int(match.group(1))
    return value if value in (errno.EPERM, errno.EACCES) else None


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


def network_controls(
    *,
    temp: Path,
    profile: Path,
    harness: Path,
    report: dict,
) -> None:
    listener, thread, control = start_loopback()
    try:
        env = clean_environment(temp)
        positive_before = run_checked(
            [
                "/usr/bin/python3",
                "-I",
                "-B",
                "-S",
                harness,
                "--_connect",
                str(control["port"]),
            ],
            cwd=temp,
            env=env,
            timeout=5,
            label="loopback positive control",
            max_output=1024,
        )
        require(
            positive_before.stdout.strip() == "connected",
            "the unsandboxed loopback positive control did not connect",
        )
        deadline = time.monotonic() + 2
        while control["state"]["accepted"] < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        require(
            control["state"]["accepted"] == 1,
            "the loopback listener did not observe exactly one positive control",
        )
        denied = run_process(
            [
                str(SANDBOX_EXEC),
                "-f",
                str(profile),
                "/usr/bin/python3",
                "-I",
                "-B",
                "-S",
                harness,
                "--_connect",
                str(control["port"]),
            ],
            cwd=temp,
            env=env,
            timeout=5,
        )
        denied_text = denied.stdout.strip()
        denied_errno = permission_denial_errno(denied_text)
        require(
            denied.returncode == 3 and denied_errno is not None,
            f"the sandboxed loopback negative control was not a permission denial: {denied_text!r}",
        )
        require(
            control["state"]["accepted"] == 1,
            "the sandboxed control unexpectedly reached the loopback listener",
        )
        positive_after = run_checked(
            [
                "/usr/bin/python3",
                "-I",
                "-B",
                "-S",
                harness,
                "--_connect",
                str(control["port"]),
            ],
            cwd=temp,
            env=env,
            timeout=5,
            label="loopback post-negative control",
            max_output=1024,
        )
        require(
            positive_after.stdout.strip() == "connected",
            "the same listener was not reachable after the sandbox denial",
        )
        deadline = time.monotonic() + 2
        while control["state"]["accepted"] < 2 and time.monotonic() < deadline:
            time.sleep(0.02)
        require(
            control["state"]["accepted"] == 2,
            "the same still-live listener did not observe the post-negative control",
        )
        report["network"] = {
            "positive_before": "connected",
            "negative": denied_text,
            "negative_errno": denied_errno,
            "positive_after": "connected",
            "accepted_connections": control["state"]["accepted"],
            "same_listener_live": True,
        }
        report["checks"]["network_positive"] = True
        report["checks"]["network_negative"] = True
        report["checks"]["network_listener_live"] = True
    finally:
        stop_loopback(listener, thread, control)

def verify_example(example: Path) -> dict:
    hashes: dict[str, str] = {}
    for relative, expected in EXAMPLE_FILES.items():
        path = example / relative
        require(path.is_file(), f"example file is missing: {relative}")
        actual = sha256_file(path)
        require(actual == expected, f"example file changed: {relative}")
        hashes[relative] = actual
    manifest = (example / "Cargo.toml").read_text(encoding="utf-8")
    require("[dependencies]" not in manifest, "example must have no dependencies")
    lock = (example / "Cargo.lock").read_text(encoding="utf-8")
    require(lock.count("[[package]]") == 1, "example lock must have one root package")
    require(f'name = "{EXAMPLE_NAME}"' in lock, "example lock root changed")
    for forbidden in ("dependencies =", "source =", "checksum ="):
        require(forbidden not in lock, f"example lock must not contain {forbidden}")
    return hashes


def write_report(report: dict) -> None:
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    require(len(text.encode("utf-8")) <= MAX_REPORT_BYTES, "report exceeded its bound")
    print(text, end="")


def new_report() -> dict:
    return {
        "schema": 1,
        "kind": "d1-toolchain-preflight",
        "name": "d1-toolchain-preflight",
        "workflow": WORKFLOW_FILE,
        "check": CHECK_NAME,
        "started_at": timestamp(),
        "finished_at": None,
        "status": "running",
        "stage": "launch",
        "reason": "",
        "provenance": {},
        "pins": {
            "rust_version": RUST_VERSION,
            "host": HOST_TRIPLE,
            "rustc_commit": RUSTC_COMMIT,
            "cargo_commit": CARGO_COMMIT,
            "channel_url": RUST_CHANNEL_URL,
            "channel_sha256": RUST_CHANNEL_SHA256,
            "archive_url": RUST_ARCHIVE_URL,
            "archive_sha256": RUST_ARCHIVE_SHA256,
            "components": list(REQUIRED_COMPONENTS),
        },
        "channel": {},
        "archive": {},
        "installation": {},
        "versions": {},
        "sandbox": {},
        "network": {},
        "example": {},
        "checks": {},
        "limits": [
            "dependency-free trusted example only; full Alloto dependency closure not attempted",
            "no candidate code, sudo, new accounts, process-tree cleanup, cancellation or publish",
            "installation and compile/run cover this single toolchain slice only",
        ],
    }


def finish(report: dict) -> None:
    report["finished_at"] = timestamp()
    write_report(report)


def main(
    argv: list[str] | None = None,
    *,
    system: str | None = None,
    machine: str | None = None,
    euid: int | None = None,
    environ: dict[str, str] | None = None,
) -> int:
    parser = argparse.ArgumentParser(
        description="Verify the pinned hosted Rust toolchain and offline example."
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
    temp: Path | None = None
    exit_code = EXIT_FAILED
    try:
        provenance = validate_launch(
            environ, system=system, machine=machine, euid=euid
        )
        report["provenance"] = provenance
        report["checks"]["launch"] = True
        report["stage"] = "temp"
        require(SANDBOX_EXEC.is_file(), "the macOS sandbox launcher is missing")
        with directory_fd(TEMP_PARENT, system_temp=True):
            temp = Path(tempfile.mkdtemp(prefix="alloto-toolchain-preflight-", dir=TEMP_PARENT))
        extract_root = prepare_temp_layout(temp)
        report["stage"] = "download"
        channel = temp / "downloads" / "channel-rust-1.100.1.toml"
        channel_info = download_pinned_file(
            url=RUST_CHANNEL_URL,
            expected_sha256=RUST_CHANNEL_SHA256,
            destination=channel,
            max_bytes=MAX_CHANNEL_BYTES,
            mode=0o444,
            label="Rust channel manifest",
        )
        report["checks"]["channel_sha256"] = True
        channel_text = read_bounded(channel, max_bytes=MAX_CHANNEL_BYTES)
        channel_metadata = verify_channel_metadata(channel_text)
        report["checks"]["channel_metadata"] = True
        archive = temp / "downloads" / f"rust-{RUST_VERSION}-{HOST_TRIPLE}.tar.xz"
        archive_info = download_pinned_file(
            url=RUST_ARCHIVE_URL,
            expected_sha256=RUST_ARCHIVE_SHA256,
            destination=archive,
            max_bytes=MAX_ARCHIVE_BYTES,
            mode=0o444,
            label="Rust distribution archive",
        )
        report["checks"]["archive_sha256"] = True
        metadata = archive_metadata(archive)
        report["checks"]["archive_components"] = True
        report["channel"] = {**channel_info, **channel_metadata}
        report["archive"] = {
            **archive_info,
            "top": metadata["top"],
            "components": metadata["components"],
            "required_components": metadata["required_components"],
            "installer_version": metadata["installer_version"],
            "expected_file_count": metadata["expected_file_count"],
            "expected_tree_sha256": metadata["expected_tree_sha256"],
            "expected_binary_sha256": metadata["binary_sha256"],
        }

        report["stage"] = "install"
        extract_selected(archive, destination=extract_root, metadata=metadata)
        source_dir = extract_root / metadata["top"]
        installer = source_dir / "install.sh"
        require(installer.is_file(), "the official installer is missing")
        toolchain = temp / "toolchain"
        install_env = clean_environment(temp)
        install_result = run_checked(
            [
                "/bin/bash",
                installer,
                f"--prefix={toolchain}",
                f"--components={','.join(REQUIRED_COMPONENTS)}",
                "--disable-ldconfig",
            ],
            cwd=source_dir,
            env=install_env,
            timeout=900,
            label="official Rust installer",
            max_output=MAX_INSTALL_OUTPUT,
        )
        report["checks"]["installer_exit"] = True
        installed = verify_installed_tree(
            toolchain,
            expected_files=metadata["expected_files"],
            required_components=REQUIRED_COMPONENTS,
        )
        report["checks"]["installed_component_files"] = True
        report["checks"]["installed_component_list"] = True
        report["checks"]["installed_rustc_sha256"] = True
        report["checks"]["installed_cargo_sha256"] = True
        installed_hashes = installed["binary_sha256"]
        require(
            installed["tree_sha256"] == metadata["expected_tree_sha256"],
            "installed component tree does not match the verified archive",
        )
        rustc = toolchain / "bin" / "rustc"
        cargo = toolchain / "bin" / "cargo"

        report["stage"] = "versions"
        version_env = clean_environment(temp)
        version_env["PATH"] = f"{toolchain / 'bin'}:{TRUSTED_PATH}"
        rustc_result = run_checked(
            [rustc, "-vV"],
            cwd=temp,
            env=version_env,
            timeout=60,
            label="rustc version probe",
            max_output=MAX_EXAMPLE_OUTPUT,
        )
        cargo_result = run_checked(
            [cargo, "-V"],
            cwd=temp,
            env=version_env,
            timeout=60,
            label="cargo version probe",
            max_output=MAX_EXAMPLE_OUTPUT,
        )
        rustc_values = {}
        for line in rustc_result.stdout.splitlines():
            if ": " in line:
                key, value = line.split(": ", 1)
                rustc_values[key.strip()] = value.strip()
        require(
            rustc_values.get("release") == RUST_VERSION,
            "rustc release is not the reviewed version",
        )
        require(
            rustc_values.get("commit-hash") == RUSTC_COMMIT,
            "rustc commit is not the reviewed commit",
        )
        require(
            rustc_values.get("host") == HOST_TRIPLE,
            "rustc host is not the reviewed host",
        )
        cargo_text = cargo_result.stdout.strip()
        require(
            cargo_text.startswith(f"cargo {RUST_VERSION} "),
            "cargo release is not the reviewed version",
        )
        require(
            CARGO_COMMIT[:9] in cargo_text,
            "cargo commit is not the reviewed commit",
        )
        report["checks"]["rustc_version"] = True
        report["checks"]["rustc_arch"] = True
        report["checks"]["cargo_version"] = True
        report["versions"] = {
            "rustc_release": rustc_values.get("release"),
            "rustc_commit": rustc_values.get("commit-hash"),
            "rustc_host": rustc_values.get("host"),
            "cargo": cargo_text,
            "machine": machine,
            "runner_arch": provenance["runner_arch"],
        }

        report["stage"] = "example"
        cargo_home = temp / "cargo"
        target_dir = temp / "target"
        cargo_home.mkdir(mode=0o700)
        target_dir.mkdir(mode=0o700)
        require(not any(cargo_home.iterdir()), "CARGO_HOME is not empty")
        require(not any(target_dir.iterdir()), "target is not empty")
        report["checks"]["cargo_home_empty"] = True
        report["checks"]["target_empty"] = True
        example = temp / "example"
        example.mkdir(mode=0o700)
        (example / "src").mkdir(mode=0o700)
        fixture = Path(__file__).resolve().parent / "fixtures" / "toolchain-example"
        shutil.copy2(fixture / "Cargo.toml", example / "Cargo.toml")
        shutil.copy2(fixture / "Cargo.lock", example / "Cargo.lock")
        shutil.copy2(fixture / "src" / "main.rs", example / "src" / "main.rs")
        example_hashes = verify_example(example)

        profile = temp / "preflight.sb"
        profile.write_text(sandbox_profile(temp), encoding="utf-8")
        os.chmod(profile, 0o444)
        report["sandbox"] = {
            "profile_sha256": sha256_file(profile),
            "network": "OS deny-all for the offline build and example run",
            "writes": "deny-all, then only the disposable synthetic temp tree and devices",
            "reads": "real /Users paths denied",
        }
        report["checks"]["sandbox_profile"] = True
        harness = temp / "harness.py"
        shutil.copy2(Path(__file__).resolve(), harness)
        os.chmod(harness, 0o444)
        network_controls(temp=temp, profile=profile, harness=harness, report=report)

        build_env = version_env.copy()
        build_env.update(
            {
                "CARGO_HOME": str(cargo_home),
                "CARGO_TARGET_DIR": str(target_dir),
                "CARGO_NET_OFFLINE": "true",
                "RUST_BACKTRACE": "0",
            }
        )
        build_result = run_checked(
            [
                str(SANDBOX_EXEC),
                "-f",
                str(profile),
                str(cargo),
                "build",
                "--locked",
                "--offline",
            ],
            cwd=example,
            env=build_env,
            timeout=600,
            label="offline locked build",
            max_output=MAX_BUILD_OUTPUT,
        )
        report["checks"]["build_offline"] = True
        binary = (
            target_dir / "debug" / "alloto-toolchain-preflight-example"
        )
        require(binary.is_file(), "the example binary is missing")
        run_result = run_checked(
            [
                str(SANDBOX_EXEC),
                "-f",
                str(profile),
                str(binary),
            ],
            cwd=example,
            env=build_env,
            timeout=60,
            label="sandboxed example run",
            max_output=MAX_EXAMPLE_OUTPUT,
        )
        marker = run_result.stdout.strip()
        require(marker == EXAMPLE_MARKER, "the example marker is wrong")
        report["checks"]["example_exit"] = True
        report["checks"]["example_marker"] = True
        report["example"] = {
            "name": EXAMPLE_NAME,
            "source_sha256": example_hashes,
            "lock_sha256": sha256_file(example / "Cargo.lock"),
            "build_exit": build_result.returncode,
            "run_exit": run_result.returncode,
            "stdout": marker,
            "stdout_sha256": hashlib.sha256(
                run_result.stdout.encode("utf-8")
            ).hexdigest(),
            "cargo_home_empty_before": True,
            "target_empty_before": True,
        }
        report["installation"] = {
            "method": "official rust-*.tar.xz install.sh",
            "components": list(REQUIRED_COMPONENTS),
            "prefix": "private synthetic temp tree",
            "installer_exit": install_result.returncode,
            "installed_file_count": installed["file_count"],
            "installed_tree_sha256": installed["tree_sha256"],
            "installed_component_list": installed["component_list"],
            "installed_binary_sha256": installed_hashes,
        }
        report["stage"] = "complete"
        report["status"] = "passed"
        report["reason"] = (
            "pinned archive verified, installed from reviewed bytes, offline "
            "dependency-free build and example exit 0 under OS network denial"
        )
        exit_code = EXIT_OK
    except (PreflightError, OSError, ValueError, subprocess.SubprocessError) as exc:
        report["status"] = "failed"
        report["reason"] = f"{type(exc).__name__}: {exc}"
        exit_code = EXIT_FAILED
    finally:
        if temp is not None:
            shutil.rmtree(temp, ignore_errors=True)
        finish(report)
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
