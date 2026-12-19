#!/usr/bin/env python3
"""Static contract check for the cargo-packager 0.11.8 packaging configs.

This does not run cargo-packager, cargo, or the app. It parses the committed
TOML with the Python standard library and fails closed on anything that would
make the prototype unsafe or surprising:

* keys outside the cargo-packager 0.11.8 schema (typos and drift),
* a version that disagrees with [workspace.package].version,
* absolute or out-of-repository output/binary paths,
* a macOS minimum other than 12.0, or a non-`app`+`dmg` format set,
* a non-per-user NSIS installer, or a non-`nsis` Windows format set,
* signing/notarization/hook/icon/resource settings in the prototype,
* obviously secret-looking keys or values.

Usage:
    python3 scripts/release/check-packaging-config.py

Exit code 0 means every config passed; 1 prints every failure found.
"""

from __future__ import annotations

import re
import sys

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - operator error path
    sys.exit("error: Python 3.11+ is required (tomllib); found an older interpreter")

from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKSPACE_MANIFEST = REPO_ROOT / "Cargo.toml"
CONFIGS = {
    "macos": REPO_ROOT / "packaging" / "macos" / "Packager.toml",
    "windows": REPO_ROOT / "packaging" / "windows" / "Packager.toml",
}
PACKAGER_VERSION = "0.11.8"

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
        self.notes: list[str] = []

    def check(self, condition: bool, message: str) -> None:
        if not condition:
            self.errors.append(message)

    def note(self, message: str) -> None:
        self.notes.append(message)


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


def resolve_under_target(
    label: str, field: str, config_dir: Path, raw: Any, expected: Path, result: Result
) -> None:
    where = f"{label}.{field}"
    if not isinstance(raw, str) or not raw:
        result.errors.append(f"{where}: expected a non-empty relative path")
        return
    candidate = Path(raw)
    if candidate.is_absolute():
        result.errors.append(f"{where}: absolute path is not allowed: {raw}")
        return
    resolved = (config_dir / candidate).resolve()
    target_root = (REPO_ROOT / "target").resolve()
    try:
        resolved.relative_to(target_root)
    except ValueError:
        result.errors.append(f"{where}: path escapes target/: {raw} -> {resolved}")
        return
    if resolved != expected:
        result.errors.append(f"{where}: expected {expected}, got {resolved}")


def check_common(label: str, cfg: dict[str, Any], config_dir: Path, workspace_version: str, result: Result) -> None:
    reject_unknown(label, cfg, TOP_LEVEL_KEYS, result)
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
    expected_binaries = [{"path": "alloto-desktop", "main": True}]
    result.check(binaries == expected_binaries, f"{label}.binaries must be exactly {expected_binaries}")

    formats = cfg.get("formats")
    if isinstance(formats, list):
        for value in formats:
            result.check(value in FORMATS, f"{label}.formats contains unknown value '{value}'")

    resolve_under_target(
        label,
        "outDir",
        config_dir,
        cfg.get("outDir"),
        REPO_ROOT / "target" / "packager" / label,
        result,
    )
    resolve_under_target(
        label,
        "binariesDir",
        config_dir,
        cfg.get("binariesDir"),
        REPO_ROOT / "target" / "release",
        result,
    )
    result.check(
        cfg.get("outDir") == f"../../target/packager/{label}",
        f"{label}.outDir must be exactly '../../target/packager/{label}'",
    )
    result.check(
        cfg.get("binariesDir") == "../../target/release",
        f"{label}.binariesDir must be exactly '../../target/release'",
    )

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
        if name in dmg:
            reject_unknown(f"macos.dmg.{name}", dmg[name], POSITION_KEYS, result)
            require_exact_keys(f"macos.dmg.{name}", dmg[name], POSITION_KEYS, result)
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


def workspace_version() -> str:
    data = tomllib.loads(WORKSPACE_MANIFEST.read_text(encoding="utf-8"))
    return data["workspace"]["package"]["version"]


def main() -> int:
    result = Result()
    expected_version = workspace_version()
    result.note(f"workspace.package.version = {expected_version}")
    result.note(f"cargo-packager pinned by scripts/workflows = {PACKAGER_VERSION}")

    for label, path in CONFIGS.items():
        try:
            cfg = tomllib.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            result.errors.append(f"{label}: missing {path}")
            continue
        except tomllib.TOMLDecodeError as error:
            result.errors.append(f"{label}: invalid TOML in {path}: {error}")
            continue

        check_common(label, cfg, path.parent, expected_version, result)
        if label == "macos":
            check_macos(cfg, result)
        else:
            check_windows(cfg, result)

    for note in result.notes:
        print(f"note  {note}")

    if result.errors:
        for error in result.errors:
            print(f"FAIL  {error}", file=sys.stderr)
        print(f"FAIL  {len(result.errors)} packaging config problem(s)", file=sys.stderr)
        return 1

    print(
        f"PASS  packaging configs are safe for cargo-packager {PACKAGER_VERSION}, "
        "cargo build --release, and the documented artifact names"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
