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
Config-key validation is reused from `scripts/release/check-packaging-config.py`,
including its exact allowlist, so aliases such as `appdata_paths` and
`appdata-paths` cannot slip past this checker while the pinned packager accepts
them.

Checks:

* `packaging/windows/Packager.toml` stays a per-user NSIS build with no custom
  template, no preinstall section, and no app-data deletion setting (including
  the pinned packager's aliases for it), so the documented cleanup range cannot
  silently widen;
* the effective *default* install root is `%LOCALAPPDATA%\\Alloto` (from the
  pinned template, `productName`, and `installMode = "currentUser"`). A
  custom directory chosen in the installer, or a previously chosen location
  restored from the registry, is not checked here;
* a private data root expressed with `%LOCALAPPDATA%`/`%APPDATA%` is lexically
  outside that default install root. The default argument is the recommendation
  recorded in `scripts/release/upgrade/README.md`; once P/#17 commit the real
  path, the same command with `--windows-data-root` is the acceptance check;
* `--upstream-root` re-checks the extracted `cargo-packager 0.11.8` crate: crate
  version, exact `installer.nsi` digest, and the individual template lines the
  layout contract depends on.

All of this is lexical path and source evidence. It does not run the installer
and does not prove Windows path resolution, native behavior, or the location a
real user ends up with.

Exit code 0 means every requested check passed; 1 lists every failure.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import sys
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - operator error path
    sys.exit("error: Python 3.11+ is required (tomllib); found an older interpreter")

REPO_ROOT = Path(__file__).absolute().parents[3]
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
SHARED_CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"


def load_shared_checker():
    spec = importlib.util.spec_from_file_location(
        "alloto_packaging_config_validator", SHARED_CHECKER
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load the shared packaging validator: {SHARED_CHECKER}")
    module = importlib.util.module_from_spec(spec)
    # Execute the source without creating an import bytecode cache.
    exec(compile(SHARED_CHECKER.read_bytes(), str(SHARED_CHECKER), "exec"), module.__dict__)
    return module


SHARED = load_shared_checker()

PINNED_PACKAGER_VERSION = "0.11.8"
# sha256 of cargo-packager-0.11.8.crate downloaded from static.crates.io, matching
# the sparse-index checksum for cargo-packager 0.11.8 (not yanked).
PINNED_CRATE_SHA256 = "9aa0f5056c4191007702931dce47054c98fe78cbbebbaff8c7c39d5ebeed123d"
# sha256 of src/package/nsis/installer.nsi inside that exact crate archive.
PINNED_NSIS_TEMPLATE_SHA256 = "3ff5fde09ae24dfc031ab91f939b290f394e2c6d3549f2c43c37414716a47b7a"

KNOWN_FOLDER_ROOTS = ("%LOCALAPPDATA%", "%APPDATA%")
# Recommendation only. No data path is committed yet; P/#17 must either adopt
# this or change the argument and this constant together.
RECOMMENDED_WINDOWS_DATA_ROOT = r"%LOCALAPPDATA%\AllotoData\desktop"

# Components Windows resolves ambiguously or differently from their spelling:
# trailing dots/spaces are stripped, colons open alternate data streams,
# wildcards/device separators are not literal filename characters, and these
# stems name devices even when an extension follows.
WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')
WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"{device}{digit}" for device in ("com", "lpt") for digit in "123456789¹²³"),
    }
)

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
        if not isinstance(raw, str) or not raw:
            raise ValueError(f"{label}: expected a non-empty Windows path")
        if raw != raw.strip():
            raise ValueError(f"{label}: path has leading or trailing whitespace: {raw!r}")
        text = raw.replace("/", "\\")
        parts = text.split("\\")
        if any(not part for part in parts):
            raise ValueError(f"{label}: path has an empty component: {raw}")
        for part in parts[1:]:
            lowered = part.lower()
            if part in (".", ".."):
                raise ValueError(f"{label}: path must not contain '.' or '..': {raw}")
            if part != part.strip():
                raise ValueError(
                    f"{label}: component has leading or trailing whitespace: {part!r}"
                )
            if part.endswith((".", " ")):
                raise ValueError(f"{label}: component has a trailing dot or space: {part!r}")
            if any(char in WINDOWS_FORBIDDEN_CHARS for char in part):
                raise ValueError(
                    f"{label}: component contains a character Windows treats specially: {part!r}"
                )
            if any(ord(char) < 32 for char in part):
                raise ValueError(f"{label}: component contains a control character: {part!r}")
            if "%" in part:
                raise ValueError(
                    f"{label}: only the leading folder token may contain '%': {part!r}"
                )
            if lowered.split(".")[0] in WINDOWS_RESERVED_NAMES:
                raise ValueError(f"{label}: component names a Windows device: {part!r}")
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


def workspace_version() -> str:
    manifest = tomllib.loads(SHARED.WORKSPACE_MANIFEST.read_text(encoding="utf-8"))
    version = manifest["workspace"]["package"]["version"]
    if not isinstance(version, str):
        raise ValueError("workspace.package.version must be a string")
    return version


def check_windows_config(cfg: dict[str, Any]) -> list[str]:
    """Run the shared validator's exact allowlist against one config table."""
    result = SHARED.Result()
    SHARED.check_common("windows", cfg, workspace_version(), result)
    SHARED.check_windows(cfg, result)
    return list(result.errors)


def install_root(cfg: dict[str, Any]) -> Layout:
    product_name = cfg.get("productName")
    if not isinstance(product_name, str) or not product_name:
        raise ValueError("windows.productName is required to derive the install root")
    return Layout(
        ("%localappdata%", product_name.lower()),
        rf"%LOCALAPPDATA%\{product_name}",
    )


def check_data_root(data_root: Layout, root: Layout) -> list[str]:
    """Compare against the default derived root. This is a lexical check only."""
    errors: list[str] = []
    if data_root == root:
        errors.append(
            f"data root equals the default lexical install root {root}; "
            "keep private data outside it"
        )
    elif data_root.is_strictly_inside(root):
        errors.append(
            f"data root {data_root} is inside the default lexical install root {root}; "
            "keep private data outside the directory the installer owns"
        )
    return errors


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
            "cargo-packager template. Lexical and offline; never installs anything."
        )
    )
    parser.add_argument(
        "--windows-data-root",
        default=RECOMMENDED_WINDOWS_DATA_ROOT,
        help=(
            "Windows private-data root to check, written with %%LOCALAPPDATA%% or "
            "%%APPDATA%% (default: the recorded recommendation "
            f"{RECOMMENDED_WINDOWS_DATA_ROOT.replace('%', '%%')})"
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
    if errors:
        for error in errors:
            print(f"FAIL  {error}", file=sys.stderr)
        return 1
    root = install_root(cfg)
    try:
        data_root = Layout.parse(args.windows_data_root, "--windows-data-root")
    except ValueError as exc:
        errors.append(str(exc))
    else:
        errors.extend(check_data_root(data_root, root))
    if args.upstream_root is not None:
        errors.extend(check_upstream(args.upstream_root))
    if errors:
        for error in errors:
            print(f"FAIL  {error}", file=sys.stderr)
        return 1
    print(
        f"PASS  windows default install root (lexical: pinned template + productName): {root}"
    )
    print(
        "note  a custom directory chosen in the installer, or a previous install location "
        "restored from HKCU, can differ; native Windows installer behavior is not proven"
    )
    print(f"PASS  private data root {data_root} is lexically outside that default install root")
    if args.windows_data_root == RECOMMENDED_WINDOWS_DATA_ROOT:
        print(
            "note  checked the recorded lexical recommendation; no data path is committed yet, "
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
    print(
        "ok    lexical, offline check only; nothing was installed, launched, signed, or "
        "downloaded, and native installer behavior remains unproven"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
