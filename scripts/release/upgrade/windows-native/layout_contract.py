#!/usr/bin/env python3
"""Pure Windows install-layout contract and verdict for the native I-slice trial.

This module holds no Windows-only imports. It is the reviewable, host-agnostic
half of the trial:

* Windows path parsing and containment rules (case-insensitive, component-wise,
  never a string-prefix test, so ``...\\Alloto`` and ``...\\AllotoData`` are
  siblings, not parent/child);
* the expected default per-user install root derived from the *native*
  ``FOLDERID_LocalAppData`` path plus the committed ``productName``;
* the expected private data root ``<FOLDERID_LocalAppData>\\AllotoData\\desktop``;
* the pinned cargo-packager 0.11.8 archive and NSIS template digests;
* the verdict over an observation produced by ``run_native_trial.py``.

The verdict deliberately never uses the ``LOCALAPPDATA`` environment variable to
derive an expected path. It records the observed environment value as a note and
uses the native known folder for every expectation, so overriding the
environment cannot silently move the comparison target.

Usage:
    python3 scripts/release/upgrade/windows-native/layout_contract.py \
        --observation observation.json \
        --github-summary "$GITHUB_STEP_SUMMARY"

Exit code 0 means every check passed; 1 lists every failure. The helper does
not install, launch, sign, upload, or publish anything.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - operator error path
    sys.exit("error: Python 3.11+ is required (tomllib); found an older interpreter")

REPO_ROOT = Path(__file__).absolute().parents[4]
WINDOWS_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
WORKSPACE_MANIFEST = REPO_ROOT / "Cargo.toml"

SCHEMA = "alloto.windows-native-install-layout.observation.v1"
FOLDERID_LOCAL_APPDATA = "F1B32785-6FBA-4FCF-9D55-7B8E7F157091"
FOLDERID_PROGRAMS = "A77F5D77-2E2B-44C3-A6A2-ABA601054A51"
FOLDERID_COMMON_PROGRAMS = "0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8"
PINNED_PACKAGER_VERSION = "0.11.8"
PINNED_TOOL_VERSION = "cargo-packager 0.11.8"
# sha256 of cargo-packager-0.11.8.crate from static.crates.io, matching the
# crates.io sparse-index checksum for 0.11.8 (not yanked).
PINNED_CRATE_SHA256 = "9aa0f5056c4191007702931dce47054c98fe78cbbebbaff8c7c39d5ebeed123d"
# sha256 of src/package/nsis/installer.nsi inside that exact crate archive.
PINNED_NSIS_TEMPLATE_SHA256 = "3ff5fde09ae24dfc031ab91f939b290f394e2c6d3549f2c43c37414716a47b7a"
# Relative to the native LocalAppData/.cargo-packager cache. None is unreviewed.
NSIS_PLUGIN_PINS: dict[str, str | None] = {
    "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll": None,
    "NSIS/Plugins/x86-unicode/ApplicationID.dll": None,
}
# Upstream provenance inspected on 2026-12-21 from the pinned cargo-packager
# 0.11.8 source and the public release metadata. These records are diagnostic:
# they are not digests and must never fill NSIS_PLUGIN_PINS. A digest computed
# from bytes fetched on this machine is not an upstream commitment, and a SHA-1
# commitment is not the reviewed SHA-256 this trial requires. No signature
# analysis was performed.
NSIS_PLUGIN_PROVENANCE: dict[str, dict[str, str | None]] = {
    "NSIS/Plugins/x86-unicode/ApplicationID.dll": {
        "download": "https://github.com/tauri-apps/binary-releases/releases/download/nsis-plugins-v0/NSIS-ApplicationID.zip",
        "upstream": (
            "connectiblutz/NSIS-ApplicationID release 1.1 "
            "(tag commit ad7e5084c69342d8f9fa7c66c6a135ca04e3c284), re-uploaded "
            "under tauri-apps/binary-releases tag nsis-plugins-v0 "
            "(release target branch dev, tag commit 826d39332614fbeefc9dbdbcb8c7ffa38a20af34)"
        ),
        "upstream_sha256": None,
        "upstream_sha1": None,
    },
    "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll": {
        "download": "https://github.com/tauri-apps/nsis-tauri-utils/releases/download/nsis_tauri_utils-v0.2.1/nsis_tauri_utils.dll",
        "upstream": (
            "tauri-apps/nsis-tauri-utils tag nsis_tauri_utils-v0.2.1 "
            "(commit c3a4447060a260c5e4e09d94284948c4f864da02)"
        ),
        "upstream_sha256": None,
        "upstream_sha1": "53A7CFAEB6A4A9653D6D5FBFF02A3C3B8720130A",
    },
}
# cargo-packager 0.11.8 also downloads the NSIS toolchain on Windows. Its crate
# source verifies only a SHA-1 and publishes no SHA-256, so this package input
# is not pinnable from the reviewed upstream material either.
NSIS_TOOLCHAIN_PROVENANCE: dict[str, str | None] = {
    "download": "https://github.com/tauri-apps/binary-releases/releases/download/nsis-3.9/nsis-3.09.zip",
    "upstream": (
        "SourceForge NSIS 3.09, re-uploaded under tauri-apps/binary-releases "
        "tag nsis-3.9 (release target branch dev)"
    ),
    "upstream_sha256": None,
    "upstream_sha1": "586855A743A6E0ADE203D8758AF303A48EE0716B",
}
# Matching cache files after packaging do not prove those bytes went into the installer.
NSIS_PLUGIN_PROVISIONING_REVIEWED = False

# Hosted acceptance policy (supersedes the previous custom NSIS provenance gate).
#
# The earlier draft refused to package or install until every NSIS plugin and
# toolchain input had a reviewed SHA-256. The hosted acceptance run explicitly
# supersedes that gate: prefer the NSIS that ships on the runner image
# (windows-2022 includes NSIS 3.10), otherwise a pinned Chocolatey ``nsis``
# package, and do not add a custom provenance gate for the NSIS test.
#
# cargo-packager 0.11.8 has no supported input for an external NSIS toolchain:
# it always installs its own copy under ``<LocalAppData>\\.cargo-packager\\NSIS``
# and runs that ``makensis.exe`` with its own ApplicationID.dll and
# nsis_tauri_utils.dll. Cargo-packager itself therefore keeps using its own
# toolchain, but the hosted trial does not install that build: it re-invokes the
# selected image/Chocolatey ``makensis`` on the ``installer.nsi`` that
# cargo-packager rendered from the pinned template, using ``!addplugindir`` for
# the separately downloaded plugin bytes, and installs only that rebuild. This
# selection is trial-only; production packaging is unchanged. The residual
# plugin trust gap below is recorded as a capability limit, never fabricated
# into a pin.
NSIS_IMAGE_MAKENSIS = r"C:\Program Files (x86)\NSIS\makensis.exe"
PINNED_CHOCO_NSIS_PACKAGE = "nsis"
PINNED_CHOCO_NSIS_VERSION = "3.10.0"
CARGO_PACKAGER_EXTERNAL_NSIS_SUPPORTED = False
EXTERNAL_NSIS_MODE = "trial-only-external-compiler"
NSIS_EXTERNAL_BUILD_SCHEMA = "alloto.windows-native-nsis-external-build.v1"
PINNED_MAKENSIS_MAJOR = 3
NSIS_PLUGIN_RELATIVE_DIR = "NSIS/Plugins/x86-unicode"
PACKAGER_INTERMEDIATES_PARTS = ("out", ".cargo-packager")
EXTERNAL_BUILD_EVIDENCE_NAME = "image-rebuild.json"
RENDERED_TEMPLATE_NAME = "installer.nsi"
CARGO_PACKAGER_BUILT_DIR = "cargo-packager-built"
NSIS_EXTERNAL_NSIS_BLOCKER = (
    "cargo-packager 0.11.8 has no supported option to select an external NSIS: "
    "it always downloads and runs its own toolchain under "
    "%LOCALAPPDATA%\\.cargo-packager\\NSIS. The hosted trial therefore re-invokes "
    "the image or pinned Chocolatey makensis on the installer.nsi that "
    "cargo-packager rendered from the pinned template, supplies its separately "
    "downloaded plugin bytes with !addplugindir, quarantines cargo-packager's "
    "own build, and installs only the external-compiler rebuild. ApplicationID.dll "
    "publishes no upstream digest and nsis_tauri_utils.dll publishes only SHA-1, "
    "so those plugin bytes stay a trial-only residual risk rather than a reviewed "
    "pin. Production packaging still uses cargo-packager's toolchain."
)

DATA_ROOT_PARTS = ("AllotoData", "desktop")
WITNESS_FILENAME = "synthetic-witness.json"
STEP_ORDER = ("default_install", "default_overwrite", "custom_install", "custom_overwrite")
REQUIRED_PRECONDITIONS = (
    "data_parent_absent",
    "default_install_root_absent",
    "custom_target_parent_absent",
    "custom_target_absent",
    "alloto_location_key_absent",
    "alloto_uninstall_key_absent",
    "start_menu_destinations_absent",
    "install_paths_not_redirected",
)
REGISTRY_VIEWS = ("view64", "view32")

WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*')
WINDOWS_RESERVED_NAMES = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"{device}{digit}" for device in ("com", "lpt") for digit in "123456789"),
    }
)

PENDING = (
    "The packaged app was never launched. Runtime behavior, the profile directory the app "
    "actually uses, and #17's adopted state root are not verified by this trial.",
    "The uninstaller was not run. Uninstall cleanup, opt-in appdata_paths deletion, and "
    "rollback are not exercised.",
    "Only same-version installs and normal overwrite installs ran. A different-version "
    "upgrade, updater handoff, restart, and rollback are not exercised.",
    "Only the windows-2022 x64 target is in this trial's matrix. Windows 11 ARM64 native "
    "installation remains pending.",
    "No real user profile, credential, production endpoint, or signed/published package is "
    "read or written; the witness is synthetic test data.",
    "The NSIS plugin/toolchain chain has no reviewed SHA-256 upstream pin: the "
    "ApplicationID asset publishes no digest at all, while nsis_tauri_utils.dll and "
    "nsis-3.09.zip publish only SHA-1. The hosted acceptance run supersedes that "
    "provenance gate and rebuilds cargo-packager's rendered installer with the image or "
    "pinned Chocolatey makensis, whose path and version are witnessed; cargo-packager's own "
    "build is quarantined, and the plugin trust gap is recorded, not fabricated. This "
    "external-compiler selection is trial-only and does not change production packaging.",
)


class ContractError(ValueError):
    """A Windows path or packaging config violates the layout contract."""


def is_sha256(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def provenance_gaps() -> list[str]:
    """Return every unreviewed plugin/toolchain provenance gap, with its source."""
    gaps = []
    for path, pin in NSIS_PLUGIN_PINS.items():
        if is_sha256(pin):
            continue
        record = NSIS_PLUGIN_PROVENANCE.get(path, {})
        commitment = (
            f"only SHA-1 {record.get('upstream_sha1')}"
            if record.get("upstream_sha1")
            else "no upstream digest"
        )
        gaps.append(
            f"no reviewed SHA-256 pin for NSIS plugin {path}; "
            f"{record.get('upstream', 'unrecorded upstream')} publishes {commitment}"
        )
    if not is_sha256(NSIS_TOOLCHAIN_PROVENANCE.get("upstream_sha256")):
        gaps.append(
            "no reviewed SHA-256 pin for the NSIS toolchain nsis-3.09.zip; "
            f"{NSIS_TOOLCHAIN_PROVENANCE['upstream']} publishes only SHA-1 "
            f"{NSIS_TOOLCHAIN_PROVENANCE['upstream_sha1']}"
        )
    if not NSIS_PLUGIN_PROVISIONING_REVIEWED:
        gaps.append("NSIS plugin provisioning and installer provenance are not reviewed")
    return gaps


def trial_readiness() -> dict[str, Any]:
    """Report the superseded hosted-acceptance policy without refusing.

    The previous custom SHA-256 gate blocked this trial. The hosted acceptance
    run supersedes it: prefer the image NSIS, else a pinned Chocolatey package.
    Cargo-packager itself still has no external-NSIS input, so the trial rebuilds
    its rendered script with the selected makensis instead of installing
    cargo-packager's own build. ``provenance_gaps`` stays as diagnostics only.
    """
    return {
        "preferred_order": ["image", "choco"],
        "image_makensis": NSIS_IMAGE_MAKENSIS,
        "choco_package": PINNED_CHOCO_NSIS_PACKAGE,
        "choco_version": PINNED_CHOCO_NSIS_VERSION,
        "cargo_packager_external_input": CARGO_PACKAGER_EXTERNAL_NSIS_SUPPORTED,
        "trial_compiler_selection": EXTERNAL_NSIS_MODE,
        "residual_blocker": NSIS_EXTERNAL_NSIS_BLOCKER,
        "provenance_gaps": provenance_gaps(),
    }


def parse_makensis_version(output: Any) -> str:
    """Return the ``v3.<minor>`` token from ``makensis /VERSION`` output.

    Any other text, a non-3 major version, or a missing version fails closed.
    """
    if not isinstance(output, str):
        raise ContractError("makensis /VERSION output is not text")
    match = re.search(r"(?<![\w.])v(\d+)\.(\d+)(?:\.(\d+))?(?![\w.])", output)
    if match is None:
        raise ContractError(
            f"makensis did not report a parseable version: {output.strip()!r}"
        )
    if int(match.group(1)) != PINNED_MAKENSIS_MAJOR:
        raise ContractError(
            f"makensis version {match.group(0)!r} is not major "
            f"{PINNED_MAKENSIS_MAJOR}; refusing an unknown compiler"
        )
    return match.group(0)


def external_build_errors(evidence: Any, installer_name: Any) -> list[str]:
    """Validate the trial-only external-compiler rebuild evidence."""
    errors: list[str] = []
    if not isinstance(evidence, dict):
        return ["external_build evidence is missing or is not an object"]
    if evidence.get("schema") != NSIS_EXTERNAL_BUILD_SCHEMA:
        errors.append(
            f"external_build.schema must be {NSIS_EXTERNAL_BUILD_SCHEMA!r}, "
            f"got {evidence.get('schema')!r}"
        )
    if evidence.get("mode") != EXTERNAL_NSIS_MODE:
        errors.append(f"external_build.mode must be {EXTERNAL_NSIS_MODE!r}")
    if installer_name is not None and evidence.get("installer_name") != installer_name:
        errors.append(
            f"external_build.installer_name {evidence.get('installer_name')!r} is not "
            f"the packaged {installer_name!r}"
        )

    compiler = evidence.get("compiler")
    if not isinstance(compiler, dict):
        errors.append("external_build.compiler must be an object")
        compiler = {}
    try:
        compiler_path = parse_windows_path(compiler.get("path"), "compiler.path")
    except ContractError as exc:
        errors.append(str(exc))
    else:
        pinned = parse_windows_path(NSIS_IMAGE_MAKENSIS, "pinned makensis")
        if not same_path(compiler_path, pinned):
            errors.append(
                f"compiler.path {compiler_path} must be the image or pinned Chocolatey "
                f"makensis {pinned}; no other compiler may build the trial installer"
            )
    try:
        parse_makensis_version(compiler.get("version"))
    except ContractError as exc:
        errors.append(f"makensis version is not the witnessed v3 form: {exc}")
    if compiler.get("probe_exit_code") != 0:
        errors.append("the makensis version probe did not exit 0")
    if compiler.get("fallback_to_cargo_packager_toolchain") is not False:
        errors.append(
            "the rebuild must not fall back to cargo-packager's downloaded compiler"
        )

    plugin_search = evidence.get("plugin_search")
    if not isinstance(plugin_search, dict):
        errors.append("external_build.plugin_search must be an object")
        plugin_search = {}
    if plugin_search.get("mechanism") != "!addplugindir":
        errors.append(
            "external_build.plugin_search.mechanism must be '!addplugindir'; the plugins "
            "are separate inputs and must not be copied into the image"
        )
    try:
        plugin_path = parse_windows_path(
            plugin_search.get("directory"), "plugin_search.directory"
        )
    except ContractError as exc:
        errors.append(str(exc))
    else:
        expected_tail = tuple(
            part.casefold() for part in (".cargo-packager", *NSIS_PLUGIN_RELATIVE_DIR.split("/"))
        )
        if tuple(part.casefold() for part in plugin_path.parts[-len(expected_tail):]) != expected_tail:
            errors.append(
                f"plugin_search.directory {plugin_path} must be cargo-packager's "
                ".cargo-packager\\NSIS\\Plugins\\x86-unicode cache directory"
            )
    # plugin_search.sha256 is observed evidence, not a review gate. The plugin
    # bytes have no reviewed SHA-256 upstream pin, so a missing or differing
    # digest is logged by the observation and never refuses the rebuild here.

    rendered = evidence.get("rendered_template")
    if not isinstance(rendered, dict):
        errors.append("external_build.rendered_template must be an object")
        rendered = {}
    try:
        rendered_path = parse_windows_path(rendered.get("path"), "rendered_template.path")
    except ContractError as exc:
        errors.append(str(exc))
    else:
        if rendered_path.name.casefold() != RENDERED_TEMPLATE_NAME:
            errors.append(
                f"rendered_template.path must point at {RENDERED_TEMPLATE_NAME!r}"
            )
    if not is_sha256(rendered.get("sha256")):
        errors.append("rendered_template.sha256 is not a lowercase 64-hex digest")

    for label in ("cargo_packager_built", "rebuilt"):
        entry = evidence.get(label)
        if not isinstance(entry, dict):
            errors.append(f"external_build.{label} must be an object")
            continue
        if installer_name is not None and entry.get("name") != installer_name:
            errors.append(
                f"external_build.{label}.name {entry.get('name')!r} is not the packaged "
                f"{installer_name!r}"
            )
        if not is_sha256(entry.get("sha256")):
            errors.append(f"external_build.{label}.sha256 is not a lowercase 64-hex digest")
        if not isinstance(entry.get("bytes"), int) or entry.get("bytes", 0) <= 0:
            errors.append(f"external_build.{label}.bytes must be a positive integer")
    built = evidence.get("cargo_packager_built")
    rebuilt = evidence.get("rebuilt")
    if isinstance(built, dict) and isinstance(rebuilt, dict):
        if is_sha256(built.get("sha256")) and built.get("sha256") == rebuilt.get("sha256"):
            errors.append(
                "the rebuild digest equals cargo-packager's own build; the external compiler "
                "is not proven to have produced the installed installer"
            )
    return errors


def packager_digest_errors(packager: dict[str, Any]) -> list[str]:
    errors = []
    if packager.get("crate_archive_sha256") != PINNED_CRATE_SHA256:
        errors.append(
            "the cargo-packager 0.11.8 crate archive digest does not match the pinned "
            f"{PINNED_CRATE_SHA256}"
        )
    if packager.get("template_sha256") != PINNED_NSIS_TEMPLATE_SHA256:
        errors.append(
            "the NSIS installer template digest does not match the pinned "
            f"{PINNED_NSIS_TEMPLATE_SHA256}"
        )
    # Plugin digests are observed and logged by the trial, but they are not a
    # readiness or match gate: ApplicationID.dll publishes no upstream digest and
    # nsis_tauri_utils.dll publishes only SHA-1. The hosted acceptance run
    # supersedes the earlier provenance gate, so a missing or differing plugin
    # digest is recorded by the observation, never turned into a refusal here.
    return errors


def packager_probe_errors(probe: dict[str, Any]) -> list[str]:
    errors = []
    if probe.get("tool_version") != PINNED_TOOL_VERSION:
        errors.append(
            f"cargo-packager tool version is {probe.get('tool_version')!r}, "
            f"expected exactly {PINNED_TOOL_VERSION!r}"
        )
    if probe.get("tool_probe_exit_code") != 0:
        errors.append("the cargo-packager version probe did not exit 0")
    return errors


def _validate_component(part: str, label: str) -> None:
    if not part:
        raise ContractError(f"{label}: path has an empty component")
    if part in (".", ".."):
        raise ContractError(f"{label}: path must not contain '.' or '..'")
    if part != part.strip():
        raise ContractError(f"{label}: component has leading or trailing whitespace: {part!r}")
    if part.endswith((".", " ")):
        raise ContractError(f"{label}: component has a trailing dot or space: {part!r}")
    if any(char in WINDOWS_FORBIDDEN_CHARS for char in part):
        raise ContractError(
            f"{label}: component contains a character Windows treats specially: {part!r}"
        )
    if any(ord(char) < 32 for char in part):
        raise ContractError(f"{label}: component contains a control character: {part!r}")
    if "%" in part:
        raise ContractError(
            f"{label}: use a resolved native path, not an environment token: {part!r}"
        )
    if part.split(".")[0].casefold() in WINDOWS_RESERVED_NAMES:
        raise ContractError(f"{label}: component names a Windows device: {part!r}")


@dataclass(frozen=True)
class WinPath:
    """An absolute drive path kept as components for Windows-safe comparison."""

    parts: tuple[str, ...]

    def __str__(self) -> str:
        return "\\".join(self.parts)

    @property
    def key(self) -> tuple[str, ...]:
        return tuple(part.casefold() for part in self.parts)

    @property
    def parent(self) -> "WinPath":
        if len(self.parts) <= 1:
            raise ContractError(f"the drive root has no parent: {self}")
        return WinPath(self.parts[:-1])

    @property
    def name(self) -> str:
        return self.parts[-1]

    def is_strictly_inside(self, parent: "WinPath") -> bool:
        return len(self.key) > len(parent.key) and self.key[: len(parent.key)] == parent.key


def parse_windows_path(raw: Any, label: str) -> WinPath:
    """Parse a native absolute drive path; reject tokens, UNC and ambiguous forms."""
    if not isinstance(raw, str) or not raw:
        raise ContractError(f"{label}: expected a non-empty Windows path")
    if raw != raw.strip():
        raise ContractError(f"{label}: path has leading or trailing whitespace: {raw!r}")
    if raw.startswith(("\\\\", "//")):
        raise ContractError(f"{label}: UNC/device paths are not accepted: {raw!r}")
    if len(raw) < 3 or not raw[0].isascii() or not raw[0].isalpha() or raw[1] != ":":
        raise ContractError(f"{label}: expected an absolute drive path like C:\\...: {raw!r}")
    if raw[2] not in "\\/":
        raise ContractError(f"{label}: expected an absolute drive path like C:\\...: {raw!r}")
    text = raw.replace("/", "\\")
    parts = text.split("\\")
    drive = parts[0]
    if len(drive) != 2 or drive[1] != ":":
        raise ContractError(f"{label}: invalid drive prefix: {drive!r}")
    if any(not part for part in parts):
        raise ContractError(f"{label}: path has an empty component: {raw!r}")
    for part in parts[1:]:
        _validate_component(part, label)
    return WinPath((drive.upper(), *parts[1:]))


def unquote_registry_path(raw: Any, label: str) -> WinPath:
    """Strip the installer's surrounding quotes from a registry path value."""
    if not isinstance(raw, str) or not raw:
        raise ContractError(f"{label}: expected a non-empty registry path value")
    text = raw
    if text.startswith('"') or text.endswith('"'):
        if len(text) < 2 or not (text.startswith('"') and text.endswith('"')):
            raise ContractError(f"{label}: unbalanced quotes in registry value: {raw!r}")
        text = text[1:-1]
    if '"' in text:
        raise ContractError(f"{label}: unexpected embedded quote in registry value: {raw!r}")
    return parse_windows_path(text, label)


def join_windows(base: WinPath, *names: str) -> WinPath:
    for name in names:
        if "\\" in name or "/" in name:
            raise ContractError(f"join component must be a single path component: {name!r}")
        _validate_component(name, "join")
    return WinPath((*base.parts, *names))


def same_path(left: WinPath, right: WinPath) -> bool:
    return left.key == right.key


def strictly_inside(child: WinPath, parent: WinPath) -> bool:
    return child.is_strictly_inside(parent)


def paths_overlap(left: WinPath, right: WinPath) -> bool:
    """True when one path equals or contains the other, component-wise."""
    return same_path(left, right) or strictly_inside(left, right) or strictly_inside(right, left)


def load_config(config_path: Path = WINDOWS_CONFIG, manifest_path: Path = WORKSPACE_MANIFEST) -> dict[str, Any]:
    """Read and validate only the committed facts this trial depends on."""
    try:
        config = tomllib.loads(config_path.read_text(encoding="utf-8"))
        manifest = tomllib.loads(manifest_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ContractError(f"cannot read the packaging config or workspace manifest: {exc}") from exc
    product_name = config.get("productName")
    if not isinstance(product_name, str) or not product_name:
        raise ContractError("packaging/windows/Packager.toml: productName is required")
    _validate_component(product_name, "productName")
    version = config.get("version")
    workspace_version = manifest.get("workspace", {}).get("package", {}).get("version")
    if not isinstance(version, str) or version != workspace_version:
        raise ContractError(
            f"packaging/windows/Packager.toml: version {version!r} must equal "
            f"[workspace.package].version {workspace_version!r}"
        )
    if config.get("formats") != ["nsis"]:
        raise ContractError("packaging/windows/Packager.toml: formats must be exactly ['nsis']")
    nsis = config.get("nsis")
    if not isinstance(nsis, dict):
        raise ContractError("packaging/windows/Packager.toml: [nsis] is required")
    if nsis.get("installMode") != "currentUser":
        raise ContractError("packaging/windows/Packager.toml: installMode must be 'currentUser'")
    for key in ("appdataPaths", "appdata_paths", "appdata-paths", "template", "preinstallSection"):
        if key in nsis:
            raise ContractError(
                f"packaging/windows/Packager.toml: [nsis].{key} is outside this trial's "
                "reviewed contract (the installer must keep its default cleanup and paths)"
            )
    return {"productName": product_name, "version": version}


def derive_roots(known_folder: WinPath, product_name: str) -> tuple[WinPath, WinPath]:
    """Return (expected default install root, expected private data root)."""
    default_root = join_windows(known_folder, product_name)
    data_root = join_windows(known_folder, *DATA_ROOT_PARTS)
    return default_root, data_root


def start_menu_destinations(programs_root: str, product_name: str) -> tuple[str, ...]:
    """Native Start Menu paths the currentUser NSIS installer may write.

    The pinned template writes ``$SMPROGRAMS\\$AppStartMenuFolder\\Alloto.lnk``
    in its GUI branch even for a silent install; ``/NS`` only suppresses the
    extra silent shortcut block. Every candidate must be checked before a write.
    """
    base = programs_root.rstrip("\\/")
    return (
        f"{base}\\{product_name}.lnk",
        f"{base}\\{product_name}",
        f"{base}\\{product_name}\\{product_name}.lnk",
    )


def _mapping(value: Any, label: str, errors: list[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        errors.append(f"{label}: expected an object")
        return {}
    return value


def _step_mtime(step: dict[str, Any]) -> int | None:
    files = step.get("install_files")
    if not isinstance(files, dict):
        return None
    value = files.get("uninstaller_modified_ns")
    return value if isinstance(value, int) and value > 0 else None


def _registry_root(
    step_name: str, registry: Any, version: str, errors: list[str]
) -> tuple[WinPath | None, str | None]:
    """Read the installer-owned HKCU state from every registry view that has it."""
    if not isinstance(registry, dict):
        errors.append(f"{step_name}: registry must be an object")
        return None, None
    roots: list[tuple[str, WinPath]] = []
    for view in REGISTRY_VIEWS:
        entry = registry.get(view)
        if entry is None:
            continue
        if not isinstance(entry, dict):
            errors.append(f"{step_name}: registry.{view} must be an object")
            continue
        if not any(
            entry.get(field)
            for field in (
                "uninstall_key_exists",
                "saved_location_key_exists",
                "install_location_raw",
                "saved_location_raw",
            )
        ):
            continue
        raw_install_location = entry.get("install_location_raw")
        if not isinstance(raw_install_location, str) or not raw_install_location:
            errors.append(
                f"{step_name}: registry.{view} has installer state but no InstallLocation"
            )
            continue
        try:
            root = unquote_registry_path(
                raw_install_location, f"{step_name}.registry.{view}.InstallLocation"
            )
        except ContractError as exc:
            errors.append(str(exc))
            continue
        raw_saved = entry.get("saved_location_raw")
        if not isinstance(raw_saved, str) or not raw_saved:
            errors.append(f"{step_name}: registry.{view} is missing the saved install location")
        else:
            try:
                saved = parse_windows_path(
                    raw_saved, f"{step_name}.registry.{view}.saved_location"
                )
            except ContractError as exc:
                errors.append(str(exc))
            else:
                if not same_path(root, saved):
                    errors.append(
                        f"{step_name}: registry.{view} InstallLocation {root} and saved "
                        f"location {saved} disagree"
                    )
        raw_uninstall = entry.get("uninstall_string_raw")
        if not isinstance(raw_uninstall, str) or not raw_uninstall:
            errors.append(f"{step_name}: registry.{view} is missing UninstallString")
        else:
            try:
                uninstall = unquote_registry_path(
                    raw_uninstall, f"{step_name}.registry.{view}.UninstallString"
                )
            except ContractError as exc:
                errors.append(str(exc))
            else:
                if not same_path(uninstall, join_windows(root, "uninstall.exe")):
                    errors.append(
                        f"{step_name}: registry.{view} UninstallString {uninstall} does not "
                        f"point at {root}\\uninstall.exe"
                    )
        if entry.get("display_version") != version:
            errors.append(
                f"{step_name}: registry.{view} DisplayVersion "
                f"{entry.get('display_version')!r} is not the packaged {version!r}"
            )
        roots.append((view, root))
    if not roots:
        errors.append(
            f"{step_name}: no HKCU uninstall InstallLocation was observed in either "
            "registry view"
        )
        return None, None
    first_view, first = roots[0]
    for view, root in roots[1:]:
        if not same_path(first, root):
            errors.append(
                f"{step_name}: registry views disagree ({first_view} {first} vs {view} {root})"
            )
    return first, first_view


def evaluate(observation: Any, config: dict[str, Any]) -> tuple[list[str], list[str], list[str]]:
    """Return (errors, facts, notes) for one observation. Pure and deterministic."""
    errors: list[str] = []
    facts: list[str] = []
    notes: list[str] = []
    obs = _mapping(observation, "observation", errors)
    product_name = config["productName"]
    version = config["version"]

    aborted = obs.get("aborted")
    if isinstance(aborted, str) and aborted:
        errors.append(f"trial aborted before a complete observation: {aborted}")
        return errors, facts, notes

    if obs.get("schema") != SCHEMA:
        errors.append(f"observation.schema must be {SCHEMA!r}, got {obs.get('schema')!r}")
    if obs.get("synthetic") is not True:
        errors.append("observation must be marked as a synthetic witness")
    if obs.get("runtime_app_launched") is not False:
        errors.append("the packaged app must not be launched by this trial")

    target = obs.get("target")
    arch = {"windows-x64": "x64", "windows-arm64": "arm64"}.get(target)
    if arch is None:
        errors.append(f"observation.target {target!r} is not windows-x64 or windows-arm64")
    operating_system = _mapping(obs.get("os"), "observation.os", errors)
    machine = operating_system.get("machine")
    if arch is not None:
        allowed_machines = {"x64": {"AMD64", "x86_64"}, "arm64": {"ARM64", "arm64"}}[arch]
        if machine not in allowed_machines:
            errors.append(
                f"observation.os.machine {machine!r} does not match target {target!r} "
                f"(expected one of {sorted(allowed_machines)})"
            )

    packager = _mapping(obs.get("packager"), "observation.packager", errors)
    digest_errors = packager_digest_errors(packager)
    errors.extend(digest_errors)
    errors.extend(packager_probe_errors(packager))

    installer = _mapping(obs.get("installer"), "observation.installer", errors)
    try:
        installer_path = parse_windows_path(installer.get("path"), "installer.path")
    except ContractError as exc:
        errors.append(str(exc))
        installer_path = None
    else:
        if installer.get("name") != installer_path.name:
            errors.append(
                f"installer.name {installer.get('name')!r} does not match installer.path "
                f"name {installer_path.name!r}"
            )
    if isinstance(version, str) and arch is not None:
        expected_name = f"alloto-desktop_{version}_{arch}-setup.exe"
        if installer.get("name") != expected_name:
            errors.append(
                f"installer name {installer.get('name')!r} is not the packaged "
                f"{expected_name!r}"
            )
    if not is_sha256(installer.get("sha256")):
        errors.append("installer.sha256 is not a lowercase 64-hex digest")
    if not isinstance(installer.get("bytes"), int) or installer.get("bytes", 0) <= 0:
        errors.append("installer.bytes must be a positive integer")
    staged_binary_sha256 = installer.get("staged_binary_sha256")
    if not is_sha256(staged_binary_sha256):
        errors.append("installer.staged_binary_sha256 is not a lowercase 64-hex digest")

    provisioning = _mapping(
        obs.get("nsis_provisioning"), "observation.nsis_provisioning", errors
    )
    if provisioning.get("compiler_selection") != EXTERNAL_NSIS_MODE:
        errors.append(
            "observation.nsis_provisioning.compiler_selection must be "
            f"{EXTERNAL_NSIS_MODE!r}; an observation built by cargo-packager's own "
            "downloaded compiler is not this trial's result"
        )
    external_build = provisioning.get("external_build")
    build_errors = external_build_errors(external_build, installer.get("name"))
    errors.extend(f"external_build: {error}" for error in build_errors)
    if isinstance(external_build, dict):
        rebuilt = external_build.get("rebuilt")
        built = external_build.get("cargo_packager_built")
        if isinstance(rebuilt, dict) and rebuilt.get("sha256") != installer.get("sha256"):
            errors.append(
                "the installed installer is not the external-compiler rebuild recorded by "
                "external_nsis.py"
            )
        if isinstance(built, dict) and built.get("sha256") == installer.get("sha256"):
            errors.append(
                "the installed installer is cargo-packager's own build; the trial installs "
                "only the external-compiler rebuild"
            )
        plugin_search = external_build.get("plugin_search")
        evidence_digests = (
            plugin_search.get("sha256") if isinstance(plugin_search, dict) else None
        )
        observed_digests = packager.get("nsis_plugin_sha256")
        if isinstance(evidence_digests, dict) and isinstance(observed_digests, dict):
            if any(
                evidence_digests.get(relative) != observed_digests.get(relative)
                for relative in NSIS_PLUGIN_PINS
            ):
                notes.append(
                    "the rebuild evidence and the observation recorded different "
                    "trial-only plugin digests; both are logged as observed bytes and "
                    "neither is a reviewed pin, so this is not a readiness failure"
                )

    known_folder = _mapping(obs.get("known_folder"), "observation.known_folder", errors)
    if str(known_folder.get("folder_id", "")).upper() != FOLDERID_LOCAL_APPDATA:
        errors.append(
            f"known_folder.folder_id {known_folder.get('folder_id')!r} is not "
            f"FOLDERID_LocalAppData {FOLDERID_LOCAL_APPDATA}"
        )
    try:
        known = parse_windows_path(known_folder.get("path"), "known_folder.path")
    except ContractError as exc:
        errors.append(str(exc))
        known = None

    env_raw = obs.get("env_local_appdata")
    env_path: WinPath | None = None
    if isinstance(env_raw, str) and env_raw:
        try:
            env_path = parse_windows_path(env_raw, "env_local_appdata")
        except ContractError as exc:
            notes.append(f"observed LOCALAPPDATA was ignored and not used: {exc}")
    else:
        notes.append("observed LOCALAPPDATA was absent or empty and was not used")

    default_root: WinPath | None = None
    data_root_expected: WinPath | None = None
    if known is not None:
        default_root, data_root_expected = derive_roots(known, product_name)
        if paths_overlap(default_root, data_root_expected):
            errors.append(
                f"the derived default install root {default_root} overlaps the derived "
                f"data root {data_root_expected}"
            )
        if env_path is not None:
            if same_path(env_path, known):
                facts.append(f"environment LOCALAPPDATA matched the native known folder: {known}")
            else:
                notes.append(
                    "observed environment LOCALAPPDATA differs from the native "
                    f"FOLDERID_LocalAppData ({env_path} vs {known}); every expectation uses "
                    "the native known-folder path, not the environment"
                )

    data_root = _mapping(obs.get("data_root"), "observation.data_root", errors)
    try:
        observed_data_root = parse_windows_path(data_root.get("path"), "data_root.path")
    except ContractError as exc:
        errors.append(str(exc))
        observed_data_root = None
    else:
        if data_root_expected is not None and not same_path(observed_data_root, data_root_expected):
            errors.append(
                f"data root {observed_data_root} is not the native known-folder path "
                f"{data_root_expected}"
            )
        if data_root.get("existed_before") is not False:
            errors.append("data_root.existed_before must be false before the trial creates it")
        if data_root.get("created") is not True:
            errors.append("data_root.created must be true after the trial creates it")

    preconditions = _mapping(obs.get("preconditions"), "observation.preconditions", errors)
    for name in REQUIRED_PRECONDITIONS:
        if preconditions.get(name) is not True:
            errors.append(f"precondition {name!r} was not true; the trial touched unproven state")

    witness = _mapping(obs.get("witness"), "observation.witness", errors)
    try:
        witness_path = parse_windows_path(witness.get("path"), "witness.path")
    except ContractError as exc:
        errors.append(str(exc))
        witness_path = None
    else:
        if witness_path.name.casefold() != WITNESS_FILENAME.casefold():
            errors.append(f"witness.path must end with {WITNESS_FILENAME!r}")
        if observed_data_root is not None and not strictly_inside(witness_path, observed_data_root):
            errors.append(
                f"witness {witness_path} must be strictly inside the data root "
                f"{observed_data_root}"
            )
    initial_sha256 = witness.get("initial_sha256")
    initial_bytes = witness.get("initial_bytes")
    if not is_sha256(initial_sha256):
        errors.append("witness.initial_sha256 is not a lowercase 64-hex digest")
    if not isinstance(initial_bytes, int) or initial_bytes <= 0:
        errors.append("witness.initial_bytes must be a positive integer")
    nonce = witness.get("nonce")
    if not isinstance(nonce, str) or len(nonce) < 16:
        errors.append("witness.nonce must be a synthetic nonce of at least 16 characters")
    if witness_path is not None:
        facts.append(f"synthetic witness path: {witness_path}")
    if is_sha256(initial_sha256):
        facts.append(f"synthetic witness initial sha256: {initial_sha256}")

    custom_target: WinPath | None = None
    try:
        custom_target = parse_windows_path(obs.get("custom_target"), "custom_target")
    except ContractError as exc:
        errors.append(str(exc))
    if custom_target is not None and data_root_expected is not None:
        if paths_overlap(custom_target, data_root_expected):
            errors.append(
                f"custom target {custom_target} overlaps the data root {data_root_expected}; "
                "data and program directories must not contain each other"
            )
        if default_root is not None and paths_overlap(custom_target, default_root):
            errors.append(
                f"custom target {custom_target} overlaps the expected default install root "
                f"{default_root}; the custom case must be a distinct location"
            )

    steps = obs.get("steps")
    if not isinstance(steps, list):
        errors.append("observation.steps must be a list")
        steps = []
    observed_order = [step.get("name") for step in steps if isinstance(step, dict)]
    if observed_order != list(STEP_ORDER):
        errors.append(f"steps must be exactly {list(STEP_ORDER)} in order, got {observed_order!r}")
    by_name: dict[str, dict[str, Any]] = {}
    for step in steps:
        if not isinstance(step, dict):
            errors.append("each step must be an object")
            continue
        name = step.get("name")
        if isinstance(name, str) and name:
            by_name[name] = step

    step_roots: dict[str, WinPath | None] = {}
    executables_matched = is_sha256(staged_binary_sha256)
    for name in STEP_ORDER:
        step = by_name.get(name)
        if step is None:
            executables_matched = False
            continue
        kind = "custom" if name.startswith("custom") else "default"
        expected = custom_target if kind == "custom" else default_root
        expected_label = "custom target" if kind == "custom" else "native known folder + productName"
        expected_args = ["/S", "/NS", f"/D={custom_target}"] if name == "custom_install" else ["/S", "/NS"]
        args = step.get("args")
        if args != expected_args:
            errors.append(
                f"{name}: expected silent install arguments {expected_args!r}, got {args!r} "
                "(/R is never allowed, and only custom_install may pass /D=)"
            )
        exit_code = step.get("exit_code")
        if exit_code != 0:
            errors.append(f"{name}: installer exit code is {exit_code!r}, expected 0")
        if step.get("error"):
            errors.append(f"{name}: installer error: {step.get('error')!r}")
        started = step.get("started_unix")
        finished = step.get("finished_unix")
        if not isinstance(started, (int, float)) or not isinstance(finished, (int, float)):
            errors.append(f"{name}: start/finish timestamps must be numbers")

        registry = step.get("registry")
        root, root_view = _registry_root(name, registry, version, errors)
        observed_raw = step.get("observed_install_root")
        observed_root: WinPath | None = None
        if observed_raw is not None:
            try:
                observed_root = parse_windows_path(observed_raw, f"{name}.observed_install_root")
            except ContractError as exc:
                errors.append(str(exc))
        if observed_root is not None and root is not None and not same_path(observed_root, root):
            errors.append(
                f"{name}: recorded install root {observed_root} disagrees with the registry "
                f"InstallLocation {root}"
            )
        actual = observed_root or root
        step_roots[name] = actual
        recorded_view = step.get("observed_registry_view")
        if actual is not None and root_view is not None and recorded_view != root_view:
            errors.append(
                f"{name}: recorded registry view {recorded_view!r} is not the view that held "
                f"InstallLocation {root_view!r}"
            )
        if actual is None:
            errors.append(f"{name}: no actual install root was observed")
        else:
            if expected is not None and not same_path(actual, expected):
                errors.append(
                    f"{name}: actual install root {actual} is not the expected "
                    f"{expected_label} {expected}"
                )
            if data_root_expected is not None and paths_overlap(actual, data_root_expected):
                errors.append(
                    f"{name}: actual install root {actual} overlaps the data root "
                    f"{data_root_expected}; data and program directories must not contain "
                    "each other"
                )
            if witness_path is not None and paths_overlap(actual, witness_path):
                errors.append(f"{name}: actual install root {actual} contains the witness path")

        files = _mapping(step.get("install_files"), f"{name}.install_files", errors)
        if files.get("root_exists") is not True:
            errors.append(f"{name}: the selected install root does not exist")
        if files.get("app_exe_exists") is not True:
            errors.append(f"{name}: alloto-desktop.exe is missing from the selected install root")
        if files.get("app_exe_sha256") != staged_binary_sha256:
            executables_matched = False
            errors.append(
                f"{name}: installed alloto-desktop.exe digest "
                f"{files.get('app_exe_sha256')!r} does not match the staged packaged binary "
                f"{staged_binary_sha256!r}"
            )
        if files.get("uninstaller_exists") is not True:
            errors.append(f"{name}: uninstall.exe is missing from the selected install root")
        if not isinstance(files.get("uninstaller_modified_ns"), int) or files.get(
            "uninstaller_modified_ns", 0
        ) <= 0:
            errors.append(f"{name}: uninstaller modification time was not observed")

        step_witness = _mapping(step.get("witness"), f"{name}.witness", errors)
        if step_witness.get("exists") is not True:
            errors.append(
                f"{name}: synthetic witness is missing; the install or overwrite removed it"
            )
        else:
            if step_witness.get("sha256") != initial_sha256:
                errors.append(
                    f"{name}: synthetic witness digest changed "
                    f"({step_witness.get('sha256')!r} != {initial_sha256!r}); the install or "
                    "overwrite modified it"
                )
            if step_witness.get("bytes") != initial_bytes:
                errors.append(
                    f"{name}: synthetic witness byte count changed "
                    f"({step_witness.get('bytes')!r} != {initial_bytes!r})"
                )

        if actual is not None:
            facts.append(
                f"{name}: installer exit {exit_code}; selected install root {actual}; "
                f"uninstaller mtime {files.get('uninstaller_modified_ns')}; "
                f"witness {'unchanged' if step_witness.get('sha256') == initial_sha256 else 'changed'}"
            )

    for first, second in (
        ("default_install", "default_overwrite"),
        ("custom_install", "custom_overwrite"),
    ):
        if first in by_name and second in by_name:
            before = _step_mtime(by_name[first])
            after = _step_mtime(by_name[second])
            if before is not None and after is not None and after <= before:
                errors.append(
                    f"{second}: uninstaller mtime did not advance ({before} -> {after}); the "
                    "normal overwrite step is not proven to have run"
                )

    if all(name in by_name for name in STEP_ORDER) and custom_target is not None:
        overwrite_root = step_roots.get("custom_overwrite")
        if overwrite_root is not None and not same_path(overwrite_root, custom_target):
            errors.append(
                "custom_overwrite: a normal silent overwrite did not restore the previous "
                f"custom install root {custom_target}"
            )

    if default_root is not None and data_root_expected is not None:
        facts.insert(0, f"native expected default install root: {default_root}")
        facts.insert(1, f"native expected private data root: {data_root_expected}")
    if known is not None:
        facts.insert(0, f"native FOLDERID_LocalAppData: {known}")
    if executables_matched:
        facts.append(f"installed executable matched staged packaged binary: {staged_binary_sha256}")
    if not build_errors and isinstance(external_build, dict):
        compiler = external_build.get("compiler") or {}
        rendered = external_build.get("rendered_template") or {}
        built = external_build.get("cargo_packager_built") or {}
        facts.append(
            f"installer compiled by {compiler.get('version')} at {compiler.get('path')} "
            f"from the pinned rendered template {rendered.get('sha256')} with !addplugindir "
            "for the separate plugin bytes"
        )
        facts.append(
            f"cargo-packager's own build {built.get('sha256')} was quarantined and not installed"
        )
    if not digest_errors:
        facts.append(
            "cargo-packager 0.11.8 crate and NSIS template digests matched the committed pins"
        )
    observed_plugins = packager.get("nsis_plugin_sha256")
    if isinstance(observed_plugins, dict) and observed_plugins:
        notes.append(
            "NSIS plugin digests were observed and logged only; they have no committed "
            "SHA-256 pin, so they are trial-only and not a trust claim. The hosted "
            "acceptance run supersedes the earlier provenance gate and feeds those bytes "
            "to the witnessed external makensis with !addplugindir instead of treating "
            "them as a pin."
        )
    else:
        notes.append(
            "NSIS plugin digests were not observed; the trial no longer requires them as "
            "a readiness gate. The witnessed external makensis still needs the plugin "
            "bytes to compile, and any observed digest is logged only, never a pin."
        )
    return errors, facts, notes


def render_summary(
    target: Any, facts: list[str], notes: list[str], errors: list[str]
) -> str:
    lines = [
        f"### Windows native NSIS install-layout trial: {target}",
        "",
        "#### Observed facts (this hosted run only)",
        "",
    ]
    lines += [f"- {fact}" for fact in facts] or ["- No fact was recorded."]
    if notes:
        lines += ["", "#### Notes", ""]
        lines += [f"- {note}" for note in notes]
    lines += ["", f"#### Verdict: {'PASS' if not errors else 'FAIL'}", ""]
    if errors:
        lines += [f"- FAIL: {error}" for error in errors]
    else:
        lines += [
            "- The native default/custom install roots, the data root, the pinned packager "
            "facts, and the synthetic witness all matched the contract."
        ]
    lines += ["", "#### Not claimed / pending", ""]
    lines += [f"- {item}" for item in PENDING]
    lines.append("")
    return "\n".join(lines)


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Evaluate a Windows-native install-layout observation. Pure and offline; "
            "never installs, launches, signs, uploads, or publishes."
        )
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--observation", type=Path)
    mode.add_argument("--check-trial-readiness", action="store_true", help="print the hosted NSIS acceptance policy without running the trial")
    parser.add_argument("--github-summary", type=Path)
    args = parser.parse_args(argv)
    if args.github_summary is not None and args.observation is None:
        parser.error("--github-summary requires --observation")
    return args


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if args.check_trial_readiness:
        policy = trial_readiness()
        print("ok    hosted NSIS acceptance policy (the previous provenance gate is superseded)")
        print(f"      preferred NSIS order: {', '.join(policy['preferred_order'])}")
        print(f"      image makensis: {policy['image_makensis']}")
        print(f"      choco fallback: {policy['choco_package']} {policy['choco_version']}")
        print(f"      trial compiler selection: {policy['trial_compiler_selection']}")
        print(f"      blocker: {policy['residual_blocker']}")
        return 0
    try:
        config = load_config()
    except ContractError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 1
    try:
        observation = json.loads(args.observation.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"FAIL  cannot read observation {args.observation}: {exc}", file=sys.stderr)
        if args.github_summary is not None:
            with args.github_summary.open("a", encoding="utf-8") as stream:
                stream.write(
                    render_summary(
                        "<unread>",
                        [],
                        [],
                        [f"cannot read observation {args.observation}: {exc}"],
                    )
                )
        return 1
    target = observation.get("target") if isinstance(observation, dict) else None
    errors, facts, notes = evaluate(observation, config)
    if args.github_summary is not None:
        with args.github_summary.open("a", encoding="utf-8") as stream:
            stream.write(render_summary(target, facts, notes, errors))
    for fact in facts:
        print(f"obs   {fact}")
    for note in notes:
        print(f"note  {note}")
    if errors:
        for error in errors:
            print(f"FAIL  {error}", file=sys.stderr)
        print(f"FAIL  {len(errors)} layout contract failure(s) for {target!r}", file=sys.stderr)
        return 1
    print(
        f"PASS  {target} native install roots, data root, pinned packager, and synthetic "
        "witness match the contract"
    )
    print(
        "ok    facts are from the observed Windows run only; the app was not launched, and "
        "uninstall/upgrade/ARM64 remain pending"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
