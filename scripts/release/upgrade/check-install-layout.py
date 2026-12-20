#!/usr/bin/env python3
"""Offline install-layout contract for the desktop packages (I slice, first cut).

The upstream NSIS template decides where the Windows per-user installer puts the
application and what its uninstaller is able to delete. That template is pinned
inside `cargo-packager 0.11.8`, not in this repository, so this checker keeps
the verified facts in one place and re-proves them from a locally extracted copy
of the pinned crate when one is supplied.

With no arguments it reads only the committed configs and the constants below;
it never runs cargo, cargo-packager, an installer, or the app, and it never
touches the network, the real user profile, credentials, or installed data.

Checks:

* `packaging/windows/Packager.toml` stays a per-user NSIS build with no custom
  template, no preinstall section, and no `appdataPaths`, so the documented
  cleanup range cannot silently widen;
* the effective default install root is `%LOCALAPPDATA%\\Alloto` (from the
  pinned template, `productName`, and `installMode = "currentUser"`);
* a private data root expressed with `%LOCALAPPDATA%`/`%APPDATA%` is outside the
  install root. The default argument is the recommendation recorded in
  `scripts/release/upgrade/README.md`; once P/#17 commit the real path, the same
  command with `--windows-data-root` is the acceptance check;
* `--upstream-root` re-checks the extracted `cargo-packager 0.11.8` crate: crate
  version, exact `installer.nsi` digest, and the individual template lines the
  layout contract depends on.

Exit code 0 means every requested check passed; 1 lists every failure.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - operator error path
    sys.exit("error: Python 3.11+ is required (tomllib); found an older interpreter")

REPO_ROOT = Path(__file__).absolute().parents[3]
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"

PINNED_PACKAGER_VERSION = "0.11.8"
# sha256 of cargo-packager-0.11.8.crate downloaded from static.crates.io, matching
# the sparse-index checksum for cargo-packager 0.11.8 (not yanked).
PINNED_CRATE_SHA256 = "9aa0f5056c4191007702931dce47054c98fe78cbbebbaff8c7c39d5ebeed123d"
# sha256 of src/package/nsis/installer.nsi inside that exact crate archive.
PINNED_NSIS_TEMPLATE_SHA256 = "3ff5fde09ae24dfc031ab91f939b290f394e2c6d3549f2c43c37414716a47b7a"

KNOWN_FOLDER_ROOTS = ("%LOCALAPPDATA%", "%APPDATA%")
# Effective per-user NSIS install directory for `installMode = "currentUser"`:
# `StrCpy $INSTDIR "$LOCALAPPDATA\\${PRODUCTNAME}"` in the pinned template.
INSTALL_ROOT_TEMPLATE = r"%LOCALAPPDATA%\Alloto"
# Recommendation only. No data path is committed yet; P/#17 must either adopt
# this or change the argument and this constant together.
RECOMMENDED_WINDOWS_DATA_ROOT = r"%LOCALAPPDATA%\AllotoData\desktop"

# Lines in the pinned `installer.nsi` that the layout contract depends on. The
# labels describe the behavior; the strings are matched verbatim.
REQUIRED_TEMPLATE_LINES = {
    "per-user installer requests no elevation": "RequestExecutionLevel user",
    "per-user install root sits under %LOCALAPPDATA%": r'StrCpy $INSTDIR "$LOCALAPPDATA\${PRODUCTNAME}"',
    "the installer offers a directory page (custom locations are possible)": (
        "!insertmacro MUI_PAGE_DIRECTORY"
    ),
    "the installer restores a previously chosen install location": (
        "Function RestorePreviousInstallLocation"
    ),
    "uninstall removes the install directory only when it is empty": '  RMDir "$INSTDIR"',
    "app-data deletion exists only behind the opt-in appdata_paths block": (
        "{{#if appdata_paths}}"
    ),
    "an upgrade detects and can stop a running app": "!macro CheckIfAppIsRunning",
}
# Every recursive delete in the template must live inside the opt-in
# `appdata_paths` block; our config deliberately leaves that unset.
RECURSIVE_DELETE = "RmDir /r"


class Layout:
    """Parsed Windows-style location, compared without a Windows host."""

    def __init__(self, parts: tuple[str, ...], display: str) -> None:
        self.parts = parts
        self.display = display

    @classmethod
    def parse(cls, raw: str, label: str) -> "Layout":
        if not isinstance(raw, str) or not raw.strip():
            raise ValueError(f"{label}: expected a non-empty Windows path")
        text = raw.strip().replace("/", "\\")
        parts = text.split("\\")
        if any(not part for part in parts):
            raise ValueError(f"{label}: path has an empty component: {raw}")
        if any(part in (".", "..") for part in parts):
            raise ValueError(f"{label}: path must not contain '.' or '..': {raw}")
        root = parts[0].lower()
        if root not in {token.lower() for token in KNOWN_FOLDER_ROOTS}:
            raise ValueError(
                f"{label}: start with %LOCALAPPDATA% or %APPDATA% so the check does not "
                f"need a Windows host: {raw}"
            )
        return cls((root, *(part.lower() for part in parts[1:])), text)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Layout) and self.parts == other.parts

    def __hash__(self) -> int:
        return hash(self.parts)

    def __str__(self) -> str:
        return self.display

    def is_strictly_inside(self, parent: "Layout") -> bool:
        return len(self.parts) > len(parent.parts) and self.parts[: len(parent.parts)] == parent.parts


def install_root(cfg: dict[str, Any]) -> Layout:
    product_name = cfg.get("productName")
    if not isinstance(product_name, str) or not product_name:
        raise ValueError("windows.productName is required to derive the install root")
    return Layout(
        ("%localappdata%", product_name.lower()),
        rf"%LOCALAPPDATA%\{product_name}",
    )


def check_windows_config(cfg: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    if "windows" in cfg:
        errors.append("windows: the [windows] table is not part of this prototype; allow-downgrades stays at the pinned default")
    if cfg.get("formats") != ["nsis"]:
        errors.append("windows.formats must be exactly ['nsis']")
    if cfg.get("productName") != "Alloto":
        errors.append("windows.productName must be 'Alloto' (it names the install root and uninstall key)")
    nsis = cfg.get("nsis")
    if not isinstance(nsis, dict):
        return [*errors, "windows: [nsis] table is required"]
    if nsis.get("installMode") != "currentUser":
        errors.append("windows.nsis.installMode must be 'currentUser' (per-user, no elevation)")
    for key, consequence in (
        ("template", "a custom template could replace the documented install/cleanup behavior"),
        ("preinstallSection", "a preinstall section runs arbitrary commands and can change the layout"),
        ("appdataPaths", "opting into appdata deletion widens what the uninstaller removes"),
    ):
        if key in nsis:
            errors.append(f"windows.nsis.{key} must stay unset: {consequence}")
    return errors


def check_data_root(data_root: Layout, root: Layout) -> list[str]:
    errors: list[str] = []
    if data_root == root:
        errors.append(
            f"data root equals the per-user install root {root}; keep private data outside it"
        )
    elif data_root.is_strictly_inside(root):
        errors.append(
            f"data root {data_root} is inside the per-user install root {root}; "
            "keep private data outside the directory the installer owns"
        )
    return errors


def digest_file(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_upstream(root: Path, *, require_digest: bool = True) -> list[str]:
    """Re-prove the layout facts from an extracted cargo-packager 0.11.8 tree."""
    errors: list[str] = []
    manifest = root / "Cargo.toml"
    template = root / "src" / "package" / "nsis" / "installer.nsi"
    try:
        crate = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except OSError as exc:
        return [f"upstream: cannot read {manifest}: {exc}"]
    version = crate.get("package", {}).get("version")
    if version != PINNED_PACKAGER_VERSION:
        errors.append(
            f"upstream: crate version is {version!r}, expected exactly {PINNED_PACKAGER_VERSION}"
        )
    try:
        raw = template.read_bytes()
    except OSError as exc:
        return [*errors, f"upstream: cannot read {template}: {exc}"]
    actual = hashlib.sha256(raw).hexdigest()
    if require_digest and actual != PINNED_NSIS_TEMPLATE_SHA256:
        errors.append(
            f"upstream: installer.nsi digest is {actual}, expected the pinned "
            f"{PINNED_NSIS_TEMPLATE_SHA256} for cargo-packager {PINNED_PACKAGER_VERSION}"
        )
    text = raw.decode("utf-8")
    for label, needle in REQUIRED_TEMPLATE_LINES.items():
        if needle not in text:
            errors.append(f"upstream: template no longer shows that {label}: {needle!r}")
    head, separator, tail = text.partition("{{#if appdata_paths}}")
    if not separator:
        errors.append("upstream: template lost the appdata_paths block")
    elif RECURSIVE_DELETE not in tail:
        errors.append("upstream: the appdata_paths block no longer contains the recursive delete")
    if RECURSIVE_DELETE in head:
        errors.append(
            "upstream: a recursive delete appears outside the opt-in appdata_paths block"
        )
    if 'RMDir /r "$INSTDIR"' in text or 'RmDir /r "$INSTDIR"' in text:
        errors.append("upstream: the uninstaller recursively deletes the whole install root")
    return errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Check the committed Windows install layout and, optionally, the pinned "
            "cargo-packager template. Read-only and offline; never installs anything."
        )
    )
    parser.add_argument(
        "--windows-data-root",
        default=RECOMMENDED_WINDOWS_DATA_ROOT,
        help=(
            "Windows private-data root to check, written with %%LOCALAPPDATA%% or "
            f"%%APPDATA%% (default: the recorded recommendation {RECOMMENDED_WINDOWS_DATA_ROOT})"
        ),
    )
    parser.add_argument(
        "--upstream-root",
        type=Path,
        help=(
            "path to an extracted cargo-packager-0.11.8 crate directory; verifies the "
            "crate version, the exact installer.nsi digest, and the layout lines"
        ),
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    errors: list[str] = []
    try:
        cfg = tomllib.loads(WINDOWS_CONFIG.read_text(encoding="utf-8"))
    except OSError as exc:
        print(f"FAIL  cannot read {WINDOWS_CONFIG}: {exc}", file=sys.stderr)
        return 1
    errors.extend(check_windows_config(cfg))
    root = install_root(cfg)
    data_root = Layout.parse(args.windows_data_root, "--windows-data-root")
    errors.extend(check_data_root(data_root, root))
    if args.upstream_root is not None:
        errors.extend(check_upstream(args.upstream_root))
    if errors:
        for error in errors:
            print(f"FAIL  {error}", file=sys.stderr)
        return 1
    print(
        f"PASS  windows install scope: currentUser (no elevation) -> default install root {root}"
    )
    print(f"PASS  private data root {data_root} is outside the install root")
    if args.windows_data_root == RECOMMENDED_WINDOWS_DATA_ROOT:
        print(
            "note  checked the recorded recommendation; no data path is committed yet, "
            "so P/#17 must pass the adopted path once it exists"
        )
    print(
        "PASS  uninstaller cleanup is limited to the app files it knows plus a "
        "non-recursive install-directory removal; appdata deletion stays opt-in and unset"
    )
    if args.upstream_root is not None:
        print(
            f"PASS  {args.upstream_root} is cargo-packager {PINNED_PACKAGER_VERSION} with the "
            "pinned NSIS template and layout lines"
        )
    print("ok    nothing was installed, launched, signed, or downloaded")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))