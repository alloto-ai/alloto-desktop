#!/usr/bin/env python3
"""Static contract and guarded native runner for cargo-packager 0.11.8.

With no arguments this does not run cargo-packager, cargo, or the app. It parses the committed
TOML with the Python standard library and fails closed on anything that would
make the prototype unsafe or surprising:

* keys outside the cargo-packager 0.11.8 schema (typos and drift),
* a version that disagrees with [workspace.package].version,
* output/binary paths outside the fresh packaging attempt,
* a macOS minimum other than 12.0, or a non-`app`+`dmg` format set,
* a non-per-user NSIS installer, or a non-`nsis` Windows format set,
* signing/notarization/hook/icon/resource settings in the prototype,
* obviously secret-looking keys or values.

After a native package run, `--verify-payload <matrix-target>` finds that one
fresh attempt, checks the actual updater payload against the configured 128 MiB
trial ceiling, and can append a configured-versus-observed evidence section to
`GITHUB_STEP_SUMMARY`. It never installs, launches, signs, uploads, or publishes
anything.

A regular macOS package may pass `--target-arch arm64` to cross-build the thin
ARM app on the X64 `macos-15-intel` host. That explicit target is rejected for
Windows, for a test-endpoint build, and whenever `CARGO_BUILD_TARGET` is set;
without it the host architecture still selects the target.

The Intel x86_64 release/rehearsal producer may pass `--source-only` to ask
cargo-packager 0.11.8 for the app bundle only. It skips the unused unsigned DMG
while keeping the executable, architecture/minimum gates, updater archive, and
size validation. It is rejected for Windows, test-endpoint builds, and any host
other than Intel x86_64; it may be combined with the existing `--target-arch
arm64` Intel-to-ARM cross so the ARM companion DMG can be built from the same
verified app.

Usage:
    python3 scripts/release/check-packaging-config.py
    python3 scripts/release/check-packaging-config.py --verify-payload macos-arm64
    python3 scripts/release/check-packaging-config.py --package macos --target-arch arm64
    python3 scripts/release/check-packaging-config.py --package macos --source-only
    python3 scripts/release/check-packaging-config.py --package macos --source-only --target-arch arm64
    python3 scripts/release/check-packaging-config.py --verify-payload windows-x64 \
        --github-summary "$GITHUB_STEP_SUMMARY"

Exit code 0 means every config passed; 1 prints every failure found.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - operator error path
    sys.exit("error: Python 3.11+ is required (tomllib); found an older interpreter")

from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).absolute().parents[2]
WORKSPACE_MANIFEST = REPO_ROOT / "Cargo.toml"
CONFIGS = {
    "macos": REPO_ROOT / "packaging" / "macos" / "Packager.toml",
    "windows": REPO_ROOT / "packaging" / "windows" / "Packager.toml",
}
PACKAGER_VERSION = "0.11.8"
STAGE_ROOT = REPO_ROOT / "target" / "packager"

# Configured ceiling, mirrored from the updater trial transport's
# TRIAL_MAX_IN_MEMORY_BYTES (crates/alloto-updater). This prototype keeps its
# own copy so it does not share modules with the updater slice; it only compares
# observed payload bytes against the value and never downloads or installs.
CONFIGURED_UPDATER_MAX_BYTES = 128 * 1024 * 1024

# The four free hosted matrix targets and the native architecture each produces.
# Values match cargo-packager 0.11.8's artifact suffix on this prototype.
MATRIX_TARGETS = {
    "macos-arm64": ("macos", "aarch64"),
    "macos-x64": ("macos", "x64"),
    "windows-x64": ("windows", "x64"),
    "windows-arm64": ("windows", "arm64"),
}

# The one explicit regular cross target: a thin ARM Mach-O on an Intel macOS
# host. The mapped target triple is used for both cargo and cargo-packager.
EXPLICIT_MACOS_TARGETS = {"arm64": ("aarch64-apple-darwin", "aarch64")}

# Map cargo-packager artifact suffixes to the host architecture vocabulary so
# the evidence can report whether the observed target was built natively.
TARGET_HOST_ARCH = {"aarch64": "arm64", "x64": "x86_64", "arm64": "arm64"}

# Top-level fields of cargo_packager::config::Config in 0.11.8 (camelCase
# serialization names; `$schema`, `name` and `enabled` are accepted too).
TOP_LEVEL_KEYS = {
    "$schema",
    "name",
    "enabled",
    "productName",
    "version",
    "binaries",
    "identifier",
    "beforePackagingCommand",
    "beforeEachPackageCommand",
    "logLevel",
    "formats",
    "outDir",
    "binariesDir",
    "targetTriple",
    "description",
    "longDescription",
    "homepage",
    "authors",
    "publisher",
    "licenseFile",
    "copyright",
    "category",
    "icons",
    "fileAssociations",
    "deepLinkProtocols",
    "resources",
    "externalBinaries",
    "windows",
    "macos",
    "linux",
    "deb",
    "appimage",
    "pacman",
    "wix",
    "nsis",
    "dmg",
}
BINARY_KEYS = {"path", "main"}
MACOS_KEYS = {
    "frameworks",
    "minimumSystemVersion",
    "exceptionDomain",
    "signingIdentity",
    "providerShortName",
    "entitlements",
    "infoPlistPath",
    "embeddedProvisionprofilePath",
    "embeddedApps",
    "backgroundApp",
}
DMG_KEYS = {
    "background",
    "windowPosition",
    "windowSize",
    "appPosition",
    "appFolderPosition",
}
POSITION_KEYS = {"x", "y"}
SIZE_KEYS = {"width", "height"}
NSIS_KEYS = {
    "compression",
    "template",
    "preinstallSection",
    "headerImage",
    "sidebarImage",
    "installerIcon",
    "installMode",
    "languages",
    "customLanguageFiles",
    "displayLanguageSelector",
    "appdataPaths",
}

# Deliberately not allowed in this prototype. Signing and notarization need a
# key/certificate and belong to the user-run release path, hooks would execute
# arbitrary commands during a prototype build, and icons/resources need assets
# that do not exist yet.
FORBIDDEN_KEYS = {
    "beforePackagingCommand",
    "beforeEachPackageCommand",
    "targetTriple",
    "icons",
    "fileAssociations",
    "deepLinkProtocols",
    "resources",
    "externalBinaries",
    "signingIdentity",
    "signingCertificate",
    "signingCertificatePassword",
    "notarizationCredentials",
    "entitlements",
    "providerShortName",
    "infoPlistPath",
    "embeddedProvisionprofilePath",
    # This slice is macOS DMG + Windows NSIS only.
    "windows",
    "wix",
    "linux",
    "deb",
    "appimage",
    "pacman",
}
SECRET_KEY_PATTERN = re.compile(r"(secret|password|token|private)", re.IGNORECASE)
SECRET_VALUE_MARKERS = (
    "PRIVATE KEY",
    "BEGIN OPENSSH",
    "MINISIGN SECRET KEY",
    "-----BEGIN",
)

# Allowed `formats` enumeration values from PackageFormat 0.11.8.
FORMATS = {"all", "default", "app", "dmg", "wix", "nsis", "deb", "appimage", "pacman"}


class Result:
    def __init__(self) -> None:
        self.errors: list[str] = []

    def check(self, condition: bool, message: str) -> None:
        if not condition:
            self.errors.append(message)


def walk_strings(value: Any, where: str, result: Result) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if SECRET_KEY_PATTERN.search(str(key)):
                result.errors.append(f"{where}: key '{key}' looks credential-like")
            walk_strings(child, f"{where}.{key}", result)
    elif isinstance(value, list):
        for index, child in enumerate(value):
            walk_strings(child, f"{where}[{index}]", result)
    elif isinstance(value, str):
        for marker in SECRET_VALUE_MARKERS:
            if marker in value:
                result.errors.append(f"{where}: value contains secret marker '{marker}'")


def reject_unknown(where: str, table: dict[str, Any], allowed: set[str], result: Result) -> None:
    for key in table:
        if key not in allowed:
            result.errors.append(f"{where}: unknown cargo-packager 0.11.8 key '{key}'")


def require_exact_keys(where: str, table: dict[str, Any], expected: set[str], result: Result) -> None:
    """The prototype allows exactly these nested keys, even schema-valid extras."""
    actual = set(table)
    for key in sorted(expected - actual):
        result.errors.append(f"{where}: missing required key '{key}'")
    for key in sorted(actual - expected):
        result.errors.append(
            f"{where}: unexpected key '{key}' (prototype allows exactly {sorted(expected)})"
        )


def semverish(version: str) -> bool:
    return re.fullmatch(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?", version) is not None


def check_relative_dir(label: str, field: str, raw: Any, expected: str, result: Result) -> None:
    where = f"{label}.{field}"
    if not isinstance(raw, str) or not raw:
        result.errors.append(f"{where}: expected a non-empty relative path")
        return
    candidate = Path(raw)
    if candidate.is_absolute():
        result.errors.append(f"{where}: absolute path is not allowed: {raw}")
        return
    if ".." in candidate.parts:
        result.errors.append(f"{where}: path escapes packaging attempt: {raw}")
        return
    result.check(raw == expected, f"{where} must be exactly '{expected}'")


def check_common(label: str, cfg: dict[str, Any], workspace_version: str, result: Result) -> None:
    reject_unknown(label, cfg, TOP_LEVEL_KEYS, result)
    require_exact_keys(label, cfg, {
        "name", "productName", "identifier", "publisher", "version", "binaries", "formats", "outDir", "binariesDir",
        *(("macos", "dmg") if label == "macos" else ("nsis",)),
    }, result)
    binaries_table = cfg.get("binaries")
    if isinstance(binaries_table, list):
        for index, binary in enumerate(binaries_table):
            if isinstance(binary, dict):
                reject_unknown(f"{label}.binaries[{index}]", binary, BINARY_KEYS, result)
                require_exact_keys(f"{label}.binaries[{index}]", binary, BINARY_KEYS, result)

    present_forbidden = sorted(FORBIDDEN_KEYS & set(cfg))
    if present_forbidden:
        result.errors.append(f"{label}: prototype must not set {present_forbidden}")
    if cfg.get("enabled") is False:
        result.errors.append(f"{label}: config must stay enabled")

    result.check(cfg.get("name") == "alloto-desktop", f"{label}.name must be 'alloto-desktop'")
    result.check(cfg.get("productName") == "Alloto", f"{label}.productName must be 'Alloto'")
    result.check(cfg.get("identifier") == "ai.alloto.desktop", f"{label}.identifier must be 'ai.alloto.desktop'")
    result.check(
        re.fullmatch(r"[A-Za-z0-9.-]+", str(cfg.get("identifier", ""))) is not None,
        f"{label}.identifier must match [A-Za-z0-9.-]+",
    )
    result.check(cfg.get("publisher") == "Alloto", f"{label}.publisher must be 'Alloto'")

    version = cfg.get("version")
    result.check(isinstance(version, str) and semverish(version), f"{label}.version must be semver")
    if isinstance(version, str):
        result.check(
            version == workspace_version,
            f"{label}.version '{version}' must match workspace.package.version '{workspace_version}'",
        )

    binaries = cfg.get("binaries")
    expected_binaries = (
        [{"path": "alloto-desktop", "main": True}]
        if label == "windows"
        else [
            {"path": "alloto-desktop", "main": True},
            {"path": "alloto-update-helper", "main": False},
        ]
    )
    result.check(binaries == expected_binaries, f"{label}.binaries must be exactly {expected_binaries}")

    formats = cfg.get("formats")
    if isinstance(formats, list):
        for value in formats:
            result.check(isinstance(value, str) and value in FORMATS, f"{label}.formats contains unknown value '{value}'")

    check_relative_dir(label, "outDir", cfg.get("outDir"), "out", result)
    check_relative_dir(label, "binariesDir", cfg.get("binariesDir"), "bin", result)

    walk_strings(cfg, label, result)


def check_macos(cfg: dict[str, Any], result: Result) -> None:
    result.check(cfg.get("formats") == ["app", "dmg"], "macos.formats must be exactly ['app', 'dmg']")
    if "windows" in cfg or "nsis" in cfg:
        result.errors.append("macos: Windows-only tables must not appear")

    macos = cfg.get("macos")
    if not isinstance(macos, dict):
        result.errors.append("macos: [macos] table is required")
        return
    reject_unknown("macos.macos", macos, MACOS_KEYS, result)
    require_exact_keys("macos.macos", macos, {"minimumSystemVersion"}, result)
    result.check(
        macos.get("minimumSystemVersion") == "12.0",
        "macos.macos.minimumSystemVersion must be '12.0'",
    )

    dmg = cfg.get("dmg")
    if not isinstance(dmg, dict):
        result.errors.append("macos: [dmg] table is required")
        return
    reject_unknown("macos.dmg", dmg, DMG_KEYS, result)
    require_exact_keys(
        "macos.dmg", dmg, {"windowSize", "appPosition", "appFolderPosition"}, result
    )
    for name in ("appPosition", "appFolderPosition"):
        position = dmg.get(name)
        if not isinstance(position, dict):
            result.errors.append(f"macos.dmg.{name}: expected a table")
        else:
            require_exact_keys(f"macos.dmg.{name}", position, POSITION_KEYS, result)
    size = dmg.get("windowSize")
    if not isinstance(size, dict):
        result.errors.append("macos.dmg.windowSize is required")
    else:
        reject_unknown("macos.dmg.windowSize", size, SIZE_KEYS, result)
        require_exact_keys("macos.dmg.windowSize", size, SIZE_KEYS, result)
        for edge in ("width", "height"):
            value = size.get(edge)
            result.check(isinstance(value, int) and value > 0, f"macos.dmg.windowSize.{edge} must be positive")


def check_windows(cfg: dict[str, Any], result: Result) -> None:
    result.check(cfg.get("formats") == ["nsis"], "windows.formats must be exactly ['nsis']")
    if "macos" in cfg or "dmg" in cfg:
        result.errors.append("windows: macOS-only tables must not appear")

    nsis = cfg.get("nsis")
    if not isinstance(nsis, dict):
        result.errors.append("windows: [nsis] table is required")
        return
    reject_unknown("windows.nsis", nsis, NSIS_KEYS, result)
    require_exact_keys("windows.nsis", nsis, {"installMode", "compression"}, result)
    result.check(
        nsis.get("installMode") == "currentUser",
        "windows.nsis.installMode must be 'currentUser' (per-user, no elevation)",
    )
    result.check(
        nsis.get("compression") == "lzma",
        "windows.nsis.compression must be 'lzma'",
    )


def checked_path(path: Path, *, directory: bool, missing_ok: bool = False) -> Path:
    """Check components before resolving: canonicalizing alone hides junctions/links."""
    if not path.is_absolute() or (os.name == "nt" and not re.fullmatch(r"[A-Za-z]:\\", path.anchor)):
        raise ValueError(f"expected a local absolute path: {path}")
    for item in (*reversed(path.parents), path):
        try:
            info = item.lstat()
        except FileNotFoundError:
            if missing_ok:
                checked_path(item.parent, directory=True)
                return path
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError(f"redirected path is not allowed: {item}")
        want_dir = item != path or directory
        if not (stat.S_ISDIR if want_dir else stat.S_ISREG)(info.st_mode):
            raise ValueError(f"unexpected path type: {item}")
    canonical = path.resolve(strict=True)
    if canonical != path:
        raise ValueError(f"redirected path is not allowed: {path} resolves to {canonical}")
    return canonical


def checked_stage_root(path: Path) -> None:
    checked_path(path, directory=True)
    if os.name == "posix":
        for directory in (*path.parents, path):
            info = directory.lstat()
            if (info.st_uid not in (0, os.geteuid())
                    or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
                raise ValueError(f"untrusted staging ancestor (must not allow replacement by other users): {directory}")


def read_config(label: str, path: Path) -> tuple[bytes, dict[str, Any]]:
    manifest = checked_path(WORKSPACE_MANIFEST, directory=False)
    with manifest.open("rb") as stream:
        version = tomllib.load(stream)["workspace"]["package"]["version"]
    raw = checked_path(path, directory=False).read_bytes()
    cfg = tomllib.loads(raw.decode("utf-8"))
    result = Result()
    check_common(label, cfg, version, result)
    (check_macos if label == "macos" else check_windows)(cfg, result)
    if result.errors:
        raise ValueError("\nFAIL  ".join(result.errors))
    return raw, cfg


def refuse_overrides() -> None:
    for name in ("CARGO_PACKAGER_SIGN_PRIVATE_KEY", "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD", "CARGO_BUILD_TARGET"):
        if name in os.environ:
            raise ValueError(f"{name} is set; unset it for this unsigned native prototype")


def executable(name: str) -> Path:
    name += ".exe" if os.name == "nt" else ""
    found = shutil.which(name)
    if not found or not Path(found).is_absolute() or Path(found).name.lower() != name:
        raise ValueError(f"{name} must be available from an absolute PATH entry")
    return Path(found)


def packager_executable() -> Path:
    error = f"exactly cargo-packager {PACKAGER_VERSION} is required (install with cargo install cargo-packager --version ={PACKAGER_VERSION} --locked)"
    try:
        tool = executable("cargo-packager").resolve(strict=True)
    except ValueError as exc:
        raise ValueError(error) from exc
    probe = subprocess.run([tool, "--version"], capture_output=True, text=True, check=False)
    version = probe.stdout.splitlines()
    if probe.returncode or version != [f"cargo-packager {PACKAGER_VERSION}"]:
        raise ValueError(f"{error}; version probe returned {version!r} (exit {probe.returncode})")
    return tool


def output_files(out: Path):
    for entry in checked_path(out, directory=True).iterdir():
        is_dir = entry.is_dir()
        checked_path(entry, directory=is_dir)
        if entry.suffix.lower() == ".sig":
            raise ValueError(f"unexpected signature artifact: {entry}")
        if is_dir:
            yield from output_files(entry)
        else:
            yield entry


def digest(path: Path) -> str:
    with checked_path(path, directory=False).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def updater_payload_name(label: str, version: str, arch: str) -> str:
    """Return the unsigned updater payload name for one matrix architecture."""
    if label == "macos":
        if arch not in ("aarch64", "x64"):
            raise ValueError(f"macos updater payload architecture must be aarch64 or x64, got {arch!r}")
        return f"Alloto_{version}_{arch}.app.tar.gz"
    if label == "windows":
        if arch not in ("x64", "arm64"):
            raise ValueError(f"windows updater payload architecture must be x64 or arm64, got {arch!r}")
        return f"alloto-desktop_{version}_{arch}-setup.exe"
    raise ValueError(f"unknown packaging label: {label!r}")


def verify_payload_size(path: Path) -> int:
    """Fail closed when an observed updater payload is empty or over budget."""
    size = checked_path(path, directory=False).stat().st_size
    if size == 0:
        raise ValueError(f"expected updater payload is empty: {path}")
    if size > CONFIGURED_UPDATER_MAX_BYTES:
        raise ValueError(
            f"updater payload is {size} bytes ({size / (1024 * 1024):.2f} MiB), "
            f"above the configured {CONFIGURED_UPDATER_MAX_BYTES} byte "
            f"({CONFIGURED_UPDATER_MAX_BYTES // (1024 * 1024)} MiB) trial ceiling: {path}"
        )
    return size


def find_packaging_attempt(label: str) -> Path:
    """Require exactly one fresh attempt so a stale directory cannot be summarized."""
    try:
        candidates = [checked_path(path, directory=True) for path in STAGE_ROOT.glob(f"{label}-*") if path.is_dir()]
    except FileNotFoundError:
        candidates = []
    if len(candidates) != 1:
        try:
            stage = STAGE_ROOT.relative_to(REPO_ROOT)
        except ValueError:
            stage = STAGE_ROOT
        raise ValueError(
            f"expected exactly one {label} packaging attempt under {stage}, "
            f"found {len(candidates)}; keep exactly one fresh attempt before verifying"
        )
    checked_path(candidates[0] / "out", directory=True)
    return candidates[0]


def verified_macos_host_arch() -> str:
    """Return the real macOS host architecture, cross-checked with runner facts."""
    if sys.platform != "darwin":
        raise ValueError("the macOS host architecture requires macOS")
    # hw.optional.arm64 tests the OS, not the architecture of a Rosetta process.
    probe = subprocess.check_output(
        ["/usr/sbin/sysctl", "-in", "hw.optional.arm64"], text=True
    ).strip()
    if probe not in ("", "0", "1"):
        raise ValueError(f"unsupported macOS architecture probe result: {probe!r}")
    arch = "arm64" if probe == "1" else "x86_64"
    if os.environ.get("GITHUB_ACTIONS") == "true":
        runner_arch = os.environ.get("RUNNER_ARCH")
        expected = {"ARM64": "arm64", "X64": "x86_64"}.get(runner_arch or "")
        if expected != arch:
            raise ValueError(
                f"RUNNER_ARCH {runner_arch!r} does not match the verified host "
                f"architecture {arch!r}"
            )
    return arch


def payload_evidence_markdown(target: str, label: str, cfg: dict[str, Any], path: Path,
                              size: int, sha256: str, *,
                              host_arch: str | None = None) -> str:
    """Keep the configured contract and this run's observed bytes visibly separate."""
    arch = MATRIX_TARGETS[target][1]
    headroom = CONFIGURED_UPDATER_MAX_BYTES - size
    configured_mib = CONFIGURED_UPDATER_MAX_BYTES // (1024 * 1024)
    lines = [
        f"### Updater payload evidence: {target}",
        "",
        "#### Configured contract (not measured by this job)",
        "",
        f"- updater trial in-memory ceiling: {CONFIGURED_UPDATER_MAX_BYTES} bytes ({configured_mib} MiB)",
    ]
    if label == "macos":
        lines.append(
            f"- macOS minimumSystemVersion: {cfg['macos']['minimumSystemVersion']} "
            "(packaging/macos/Packager.toml)"
        )
        lines.append("- minimum-OS runtime behavior: not executed by this packaging prototype")
    else:
        lines.append(
            f"- Windows installer mode: {cfg['nsis']['installMode']} "
            "(packaging/windows/Packager.toml)"
        )
    lines += [
        "",
        "#### Observed in this run (unsigned, unpublished)",
        "",
        f"- target: {target} ({arch} package)",
    ]
    if host_arch is not None:
        native = host_arch == TARGET_HOST_ARCH[arch]
        lines += [
            f"- build host: {host_arch} (verified on this macOS runner)",
            f"- native: {'true' if native else 'false'}",
        ]
    lines += [
        f"- updater payload: `{path.name}`",
        f"- bytes: {size}",
        f"- MiB: {size / (1024 * 1024):.2f}",
        f"- sha256: `{sha256}`",
        f"- headroom to configured ceiling: {headroom} bytes ({headroom / (1024 * 1024):.2f} MiB)",
        f"- result: within the configured {configured_mib} MiB ceiling",
        "- execution: packaging only; nothing was installed, launched, signed, uploaded, or published",
        "",
    ]
    return "\n".join(lines)


def verify_payload(target: str, github_summary: Path | None) -> None:
    if target not in MATRIX_TARGETS:
        raise ValueError(f"unknown matrix target: {target!r}")
    label, arch = MATRIX_TARGETS[target]
    host_arch = (verified_macos_host_arch()
                 if label == "macos" and sys.platform == "darwin" else None)
    _, cfg = read_config(label, CONFIGS[label])
    attempt = find_packaging_attempt(label)
    path = attempt / "out" / updater_payload_name(label, cfg["version"], arch)
    size = verify_payload_size(path)
    sha256 = digest(path)
    markdown = payload_evidence_markdown(target, label, cfg, path, size, sha256,
                                         host_arch=host_arch)
    print(f"Observed updater payload: {path}")
    print(f"  bytes  {size} ({size / (1024 * 1024):.2f} MiB)")
    print(f"  limit  {CONFIGURED_UPDATER_MAX_BYTES} bytes ({CONFIGURED_UPDATER_MAX_BYTES // (1024 * 1024)} MiB), configured")
    print(f"  sha256 {sha256}")
    if github_summary is not None:
        with github_summary.open("a", encoding="utf-8") as stream:
            stream.write(markdown)
    print("ok    observed updater payload is within the configured trial ceiling; nothing was installed or published")


def verify_macos_binary(exe: Path, machine: str, env: dict[str, str]) -> None:
    architectures = subprocess.check_output(["/usr/bin/xcrun", "lipo", "-archs", exe], text=True)
    if architectures.split() != [machine]:
        raise ValueError(f"expected only native Mach-O architecture {machine}, got {architectures.strip()!r}")
    subprocess.run(["/bin/bash", REPO_ROOT / "scripts/check-macos-minimum.sh", exe], env=env, check=True)


def stage_inputs(label: str, attempt: Path, built_exe: Path,
                 built_helper: Path | None = None) -> tuple[Path, Path, Path, Path | None]:
    attempt = checked_path(attempt, directory=True)
    source, _ = read_config(label, CONFIGS[label])
    config, out, binaries = attempt / "Packager.toml", attempt / "out", attempt / "bin"
    out.mkdir(mode=0o700)
    binaries.mkdir(mode=0o700)
    with config.open("xb") as stream:
        stream.write(source)
    exe = binaries / built_exe.name
    with checked_path(built_exe, directory=False).open("rb") as src, exe.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    helper = None
    if label == "macos":
        exe.chmod(0o700)
        if built_helper is None:
            raise ValueError("the macOS payload requires the update helper binary")
        helper = binaries / built_helper.name
        with checked_path(built_helper, directory=False).open("rb") as src, helper.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        helper.chmod(0o700)
    return config, out, exe, helper


def package(label: str, *, test_endpoint: bool = False,
            target_arch: str | None = None, source_only: bool = False,
            inplace_test: bool = False) -> None:
    mac = label == "macos"
    if source_only:
        if not mac:
            raise ValueError("--source-only is macOS-only")
        if test_endpoint:
            raise ValueError("--source-only cannot be combined with --test-endpoint")
    if target_arch is not None:
        if not mac:
            raise ValueError("--target-arch is macOS-only")
        if test_endpoint:
            raise ValueError("--target-arch cannot be combined with --test-endpoint")
        if target_arch not in EXPLICIT_MACOS_TARGETS:
            raise ValueError(
                f"--target-arch must be one of {sorted(EXPLICIT_MACOS_TARGETS)!r}, "
                f"got {target_arch!r}"
            )
    if sys.platform != ("darwin" if mac else "win32"):
        raise ValueError(f"{label} packaging requires its native OS; use dry run elsewhere")
    if test_endpoint and not mac:
        raise ValueError("--test-endpoint is macOS-only")
    if test_endpoint and inplace_test:
        raise ValueError("--test-endpoint and --inplace-test are mutually exclusive")
    if inplace_test and not mac:
        raise ValueError("--inplace-test is macOS-only")
    if inplace_test and source_only:
        raise ValueError("--inplace-test cannot be combined with --source-only")
    if inplace_test and target_arch is not None:
        raise ValueError("--inplace-test cannot be combined with --target-arch")
    if not mac and sys.version_info < (3, 12, 4):
        raise ValueError("Windows packaging requires Python 3.12.4+ for private directory ACLs")
    tool = packager_executable()
    if mac:
        host_machine: str | None = None
        if target_arch is not None:
            machine = target_arch
            target, arch = EXPLICIT_MACOS_TARGETS[target_arch]
        else:
            # hw.optional.arm64 tests the OS, not the architecture of a Rosetta process.
            arm = subprocess.check_output(["/usr/sbin/sysctl", "-in", "hw.optional.arm64"], text=True).strip()
            if arm not in ("", "0", "1"):
                raise ValueError(f"unsupported macOS architecture probe result: {arm!r}")
            machine = "arm64" if arm == "1" else "x86_64"
            host_machine = machine
            target = "aarch64-apple-darwin" if machine == "arm64" else "x86_64-apple-darwin"
            arch = "aarch64" if machine == "arm64" else "x64"
        if source_only:
            if host_machine is None:
                # The explicit ARM target is the one permitted Intel-to-ARM
                # cross; the producer host itself must still be Intel.
                arm = subprocess.check_output(
                    ["/usr/sbin/sysctl", "-in", "hw.optional.arm64"], text=True
                ).strip()
                if arm not in ("", "0", "1"):
                    raise ValueError(f"unsupported macOS architecture probe result: {arm!r}")
                host_machine = "arm64" if arm == "1" else "x86_64"
            if host_machine != "x86_64":
                raise ValueError("--source-only supports only the Intel x86_64 producer")
    else:
        pwsh = executable("pwsh")
        windows_info = subprocess.check_output(
            [pwsh, "-NoProfile", "-NonInteractive", "-Command",
             "@([string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture, "
             "[Environment]::GetFolderPath('LocalApplicationData')) | ConvertTo-Json -Compress"],
            encoding="utf-8",
        )
        machine, local_app_data = json.loads(windows_info)
        if machine not in ("X64", "Arm64"):
            raise ValueError(f"unsupported Windows OS architecture: {machine}")
        arch = machine.lower()
        target = "aarch64-pc-windows-msvc" if arch == "arm64" else "x86_64-pc-windows-msvc"
        # dirs 6.0.0 uses the LocalAppData known folder, not the environment variable.
        cache = checked_path(Path(local_app_data), directory=True) / ".cargo-packager"
        require_absent_cache(cache)

    for directory in (STAGE_ROOT.parent, STAGE_ROOT):
        checked_stage_root(directory.parent)
        checked_path(directory, directory=True, missing_ok=True)
        directory.mkdir(mode=0o700, exist_ok=True)
        checked_stage_root(directory)
    attempt = Path(tempfile.mkdtemp(prefix=f"{label}-", dir=STAGE_ROOT))
    attempt_identity = attempt.lstat()
    print(f"Packaging attempt (kept for inspection): {attempt}", flush=True)
    build = attempt / "build"
    if "{" in str(build) or "}" in str(build):
        raise ValueError("checkout path must not contain Cargo build-dir template delimiters")
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(build)
    env["CARGO_BUILD_BUILD_DIR"] = str(build)
    if test_endpoint:
        features = ["--features", "alloto-desktop/test-endpoint"]
    elif inplace_test:
        features = ["--features", "alloto-desktop/inplace-update-test"]
    else:
        features = []
    # Command-line choices take precedence over Cargo config in the repo, its parents, and CARGO_HOME.
    bins = ["--bin", "alloto-desktop"]
    if mac:
        bins += ["--bin", "alloto-update-helper"]
    subprocess.run(
        [executable("cargo"), "build", "--locked", "--release", "-p", "alloto-desktop", *bins,
         *features,
         "--target", target, "--target-dir", build, "--config", f"build.build-dir={json.dumps(str(build), ensure_ascii=False)}"],
        cwd=REPO_ROOT, env=env, check=True,
    )
    checked_stage_root(attempt)
    if not os.path.samestat(attempt_identity, attempt.lstat()):
        raise ValueError("staging directory was replaced during the build")
    built_exe = build / target / "release" / ("alloto-desktop" if mac else "alloto-desktop.exe")
    built_helper = build / target / "release" / "alloto-update-helper" if mac else None
    config, out, exe, helper = stage_inputs(label, attempt, built_exe, built_helper)
    binary_digest = digest(exe)
    helper_digest = digest(helper) if helper is not None else None
    scratch = attempt / "tmp"
    scratch.mkdir(mode=0o700)
    env.update(TMPDIR=str(scratch), TMP=str(scratch), TEMP=str(scratch))
    if mac:
        verify_macos_binary(exe, machine, env)
        assert helper is not None
        verify_macos_binary(helper, machine, env)
        # The pinned tool uses HOME/Library/Caches for its DMG tools.
        env["HOME"] = str(attempt)
        (attempt / "Library").mkdir(mode=0o700)
    else:
        subprocess.run([pwsh, "-NoProfile", "-File", REPO_ROOT / "scripts/check-windows-manifest.ps1", exe], env=env, check=True)
        checked_path(cache.parent, directory=True)
        require_absent_cache(cache)
        cache.mkdir(mode=0o700)
        print(f"Reserved fresh NSIS tool cache: {cache} (kept; move it aside before another run)", flush=True)

    # 0.11.8 canonicalizes the config FILE and uses its parent as the base.
    config = checked_path(config, directory=False)
    _, cfg = read_config(label, config)
    base = config.parent
    if (base != attempt or checked_path(base / cfg["outDir"], directory=True) != out
            or checked_path(base / cfg["binariesDir"] / exe.name, directory=False) != exe
            or (helper is not None and checked_path(base / cfg["binariesDir"] / helper.name, directory=False) != helper)
            or digest(exe) != binary_digest
            or (helper is not None and digest(helper) != helper_digest)
            or any(out.iterdir())):
        raise ValueError("packager inputs or fresh output directory changed after build")
    if not mac:
        checked_path(cache, directory=True)
        if any(cache.iterdir()):
            raise ValueError(f"refusing to use nonempty reserved tool cache: {cache}")
    refuse_overrides()
    formats = ["app"] if source_only else cfg["formats"]
    subprocess.run([tool, "--config", config, "--formats", ",".join(formats), "--target", target],
                   cwd=base, env=env, check=True)

    files = set(output_files(out))
    version = cfg["version"]
    if mac:
        app = out / "Alloto.app"
        payload = app / "Contents/MacOS/alloto-desktop"
        helper_payload = app / "Contents/MacOS/alloto-update-helper"
        dmg = out / f"Alloto_{version}_{arch}.dmg"
        if not source_only:
            require_artifact(files, dmg, "DMG")
        require_artifact(files, payload, "app bundle executable")
        require_artifact(files, helper_payload, "app bundle update helper")
        if digest(payload) != binary_digest:
            raise ValueError("the app bundle executable differs from the verified build")
        if helper_digest is None or digest(helper_payload) != helper_digest:
            raise ValueError("the app bundle update helper differs from the verified build")
        if helper_payload.stat().st_mode & 0o777 != 0o700:
            raise ValueError("the app bundle update helper is not owner-executable")
        if test_endpoint:
            # A test-endpoint build is not a release payload: keep the DMG
            # distinguishable and produce no updater archive.
            renamed = out / f"Alloto_{version}_{arch}-test-endpoint.dmg"
            dmg.rename(renamed)
            dmg = renamed
            print(f"directory  {app}")
            print("test-only  alloto-desktop/test-endpoint build; no updater archive or release artifact")
            print(f"{digest(dmg)}  {dmg}")
            print("ok    packaged an unsigned, unpublished test-endpoint app and DMG; no updater archive was produced")
            return
        archive = out / updater_payload_name("macos", version, arch)
        with archive.open("xb") as stream:
            subprocess.run(["/usr/bin/tar", "-czf", "-", "Alloto.app"], cwd=out, stdout=stream,
                           env=dict(env, COPYFILE_DISABLE="1"), check=True)
        require_artifact(set(output_files(out)), archive, "updater archive")
        print(f"directory  {app}")
        if source_only:
            print("source-only  app bundle and updater archive; no unsigned DMG was requested")
            artifacts = [archive]
        else:
            artifacts = [dmg, archive]
    else:
        installer = out / updater_payload_name("windows", version, arch)
        require_artifact(files, installer, "NSIS installer")
        artifacts = [installer]
    for artifact in artifacts:
        print(f"{digest(artifact)}  {artifact}")
    payload = archive if mac else installer
    size = verify_payload_size(payload)
    print(
        f"payload {size} bytes ({size / (1024 * 1024):.2f} MiB) at or below the configured "
        f"{CONFIGURED_UPDATER_MAX_BYTES} byte ({CONFIGURED_UPDATER_MAX_BYTES // (1024 * 1024)} MiB) "
        f"trial ceiling: {payload.name}"
    )
    print("ok    packaged unsigned payloads; nothing was signed, uploaded, or published")


def require_absent_cache(cache: Path) -> None:
    try:
        cache.lstat()
    except FileNotFoundError:
        return
    raise ValueError(f"existing cargo-packager cache: {cache}; move it aside before retrying (not modified)")


def require_artifact(files: set[Path], path: Path, label: str) -> None:
    if path not in files or path.stat().st_size == 0:
        raise ValueError(f"expected {label} was not produced: {path}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--package", choices=CONFIGS)
    mode.add_argument("--dry-run", choices=("all", *CONFIGS))
    mode.add_argument("--verify-payload", choices=tuple(MATRIX_TARGETS), metavar="TARGET",
                      help="verify the observed updater payload of one completed matrix attempt")
    parser.add_argument("--github-summary", type=Path,
                        help="append the configured-versus-observed evidence to this file (requires --verify-payload)")
    parser.add_argument("--require-tool", action="store_true", help="probe only the standalone executable's version")
    parser.add_argument("--test-endpoint", action="store_true",
                        help="build the macOS package with the explicit alloto-desktop/test-endpoint feature; produces no updater archive or release artifact")
    parser.add_argument("--inplace-test", action="store_true",
                        help="build the macOS package with the nondefault alloto-desktop/inplace-update-test fixture feature and still emit the ordinary updater archive")
    parser.add_argument("--target-arch", choices=tuple(EXPLICIT_MACOS_TARGETS),
                        help="explicit regular macOS cross target (requires --package macos; never with --test-endpoint)")
    parser.add_argument("--source-only", action="store_true",
                        help="Intel x86_64 macOS release/rehearsal producer: request only the app bundle; may combine with --target-arch arm64 (never with --test-endpoint)")
    args = parser.parse_args()
    if args.github_summary is not None and args.verify_payload is None:
        parser.error("--github-summary requires --verify-payload")
    if args.test_endpoint and args.package != "macos":
        parser.error("--test-endpoint requires --package macos")
    if args.inplace_test and args.package != "macos":
        parser.error("--inplace-test requires --package macos")
    if args.test_endpoint and args.inplace_test:
        parser.error("--test-endpoint and --inplace-test are mutually exclusive")
    if args.target_arch is not None and args.package != "macos":
        parser.error("--target-arch requires --package macos")
    if args.target_arch is not None and args.test_endpoint:
        parser.error("--target-arch cannot be combined with --test-endpoint")
    if args.source_only and args.package != "macos":
        parser.error("--source-only requires --package macos")
    if args.source_only and args.test_endpoint:
        parser.error("--source-only cannot be combined with --test-endpoint")
    if args.inplace_test and args.source_only:
        parser.error("--inplace-test cannot be combined with --source-only")
    if args.inplace_test and args.target_arch is not None:
        parser.error("--inplace-test cannot be combined with --target-arch")
    refuse_overrides()
    checked_path(STAGE_ROOT, directory=True, missing_ok=True)
    for label, path in CONFIGS.items():
        read_config(label, path)
    print(f"PASS  packaging configs are safe for cargo-packager {PACKAGER_VERSION}")
    if args.require_tool:
        print(f"ok    cargo-packager {PACKAGER_VERSION}: {packager_executable()}")
    if args.package:
        package(args.package, test_endpoint=args.test_endpoint,
                target_arch=args.target_arch, source_only=args.source_only,
                inplace_test=args.inplace_test)
    elif args.verify_payload:
        verify_payload(args.verify_payload, args.github_summary)
    elif args.dry_run:
        print("Would run (no build, package, sign, upload, or publication):")
        for label in CONFIGS if args.dry_run == "all" else (args.dry_run,):
            print(f"  {label}: validate {CONFIGS[label].relative_to(REPO_ROOT)}")
            print("  cargo build --locked --release --target <native-triple> in a fresh attempt")
            print("  verify native Mach-O and scripts/check-macos-minimum.sh" if label == "macos"
                  else "  verify native PE and scripts/check-windows-manifest.ps1")
            print(f"  stage unsigned artifacts under target/packager/{label}-<fresh>/out/")
            print("  Alloto.app, Alloto_<version>_<arch>.dmg, Alloto_<version>_<arch>.app.tar.gz" if label == "macos"
                  else "  alloto-desktop_<version>_<arch>-setup.exe")
        print("  verify observed updater payload bytes against the configured 128 MiB trial ceiling")
        print("Signing: out of scope. Use only the guarded native scripts to package.")
        print("ok    dry run complete; nothing was built, packaged, installed, signed, uploaded, or published")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        sys.exit(f"FAIL  {error}")
