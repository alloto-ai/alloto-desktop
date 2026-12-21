#!/usr/bin/env python3
"""Run the bounded Windows-native install-layout trial (I slice). Windows only.

This half performs the native actions and records raw observations; it does not
decide the contract. The companion ``layout_contract.py`` re-derives every
expectation from the committed ``packaging/windows/Packager.toml``, the pinned
cargo-packager 0.11.8 facts, the *native* ``FOLDERID_LocalAppData`` path, and the
synthetic witness digest, then emits the PASS/FAIL verdict.

Safety rules enforced before any write:

* only a native Windows process runs it (``sys.platform == "win32"``);
* only the approved disposable hosted lane runs it: ``GITHUB_ACTIONS=true``,
  ``RUNNER_ENVIRONMENT=github-hosted`` and a non-empty ``RUNNER_TEMP`` are
  required before any account state is looked up or any install runs, so an
  ordinary Windows account or self-hosted machine is refused even though the
  NSIS provenance gate is gone;
* the superseded hosted-acceptance policy no longer refuses on NSIS provenance:
  it prefers the image's NSIS (else a pinned Chocolatey package), but
  cargo-packager 0.11.8 has no supported external-NSIS input and uses its own
  downloaded toolchain for its own build; the trial installs only the
  external-compiler rebuild recorded by ``external_nsis.py``, and the observed
  plugin digests are recorded as trial-only, never as a reviewed pin;
* the observation output is confined to a fresh, empty directory below the
  runner-owned temp root and is created exclusively; a caller-supplied path can
  never overwrite an existing file or follow a symlink/reparse point, including
  on a refusal path;
* refuse if ``%LOCALAPPDATA%\\AllotoData``, ``%LOCALAPPDATA%\\Alloto``, the custom
  target, either Alloto HKCU key, or an existing native Start Menu Alloto
  destination already exists, or if any install/data path is a symlink, junction
  or reparse point. The template writes a Start Menu shortcut even with ``/NS``.
  A developer machine with a real Alloto install is therefore never touched; use
  a fresh hosted runner or a disposable VM;
* never set ``LOCALAPPDATA`` to fake isolation. The native known folder is read
  with ``SHGetKnownFolderPath(FOLDERID_LocalAppData)``; the environment value is
  recorded only so the verdict can show whether it matched;
* never launch the packaged app. Only silent install/overwrite steps run
  (``/S /NS``; ``/R`` is never passed);
* only the one fresh ``target/packager/windows-*/out`` attempt produced by the
  guarded ``scripts/release/package-windows.ps1`` is used, and only after
  ``external_nsis.py`` recorded a witnessed external-compiler rebuild of the
  pinned rendered template; no arbitrary installer or compiler argument exists.

The trial installs the same unsigned package four times on one fresh runner:

1. default silent install (no ``/D=``) -> ``<FOLDERID_LocalAppData>\\Alloto``
2. normal silent overwrite (no ``/D=``) -> restores the previous default root
3. custom silent install (``/D=<fresh disjoint path>``)
4. normal silent overwrite (no ``/D=``) -> restores the previous custom root

A synthetic witness is created under
``<FOLDERID_LocalAppData>\\AllotoData\\desktop`` before step 1, and its digest is
recorded after every step. The observation JSON contains raw facts only; run
``layout_contract.py`` for the verdict.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HELPER_DIR = Path(__file__).resolve().parent
if str(HELPER_DIR) not in sys.path:
    sys.path.insert(0, str(HELPER_DIR))

import layout_contract as contract  # noqa: E402  (sibling module)

REPO_ROOT = Path(__file__).absolute().parents[4]
FOLDERID_LOCAL_APPDATA = contract.FOLDERID_LOCAL_APPDATA
SCHEMA = contract.SCHEMA
WITNESS_FILENAME = contract.WITNESS_FILENAME
UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Alloto"
SAVED_LOCATION_KEY = r"Software\Alloto\Alloto"
TARGETS = ("windows-x64", "windows-arm64")
ARCH_SUFFIX = {"windows-x64": "x64", "windows-arm64": "arm64"}
STEP_PLAN = (
    ("default_install", ["/S", "/NS"], False),
    ("default_overwrite", ["/S", "/NS"], True),
    ("custom_install", None, False),
    ("custom_overwrite", ["/S", "/NS"], True),
)
INSTALLER_TIMEOUT_SECONDS = 900
OVERWRITE_SETTLE_SECONDS = 1.25


class TrialRefused(RuntimeError):
    """A precondition failed; nothing may be changed on this host."""


def is_windows_host() -> bool:
    """The native known-folder and installer lane is only valid on Windows."""
    return os.name == "nt" and sys.platform == "win32"


def hosted_runner_errors() -> list[str]:
    """Return why this process is not the approved hosted lane, if anything.

    Shared by the install, NSIS rebuild and read-only preflight entry points.
    """
    errors = []
    if os.environ.get("GITHUB_ACTIONS") != "true":
        errors.append(
            "this lane must run on a disposable GitHub Actions runner; "
            "set GITHUB_ACTIONS=true only on that runner"
        )
    if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        errors.append(
            "this lane requires RUNNER_ENVIRONMENT=github-hosted; "
            "self-hosted runners are not the approved disposable lane"
        )
    if not os.environ.get("RUNNER_TEMP"):
        errors.append("RUNNER_TEMP is required for trial scratch")
    return errors


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


REPARSE_POINT_FLAG = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def _observation_temp_root() -> Path:
    """Return the runner-owned temp root; never a caller-selected directory."""
    for name in ("RUNNER_TEMP", "TEMP", "TMP"):
        value = os.environ.get(name)
        if value:
            return Path(value)
    return Path(tempfile.gettempdir())


def _is_strictly_inside(child: str | Path, parent: str | Path) -> bool:
    child_text = os.path.normcase(os.path.abspath(str(child)))
    parent_text = os.path.normcase(os.path.abspath(str(parent)))
    try:
        return (
            os.path.commonpath([child_text, parent_text]) == parent_text
            and child_text != parent_text
        )
    except ValueError:
        return False


def _is_redirected(info: os.stat_result) -> bool:
    return bool(
        stat.S_ISLNK(info.st_mode)
        or getattr(info, "st_file_attributes", 0) & REPARSE_POINT_FLAG
        or getattr(info, "st_reparse_tag", 0)
    )


def confined_scratch_path(path: Path, temp_root: Path) -> tuple[Path, Path]:
    """Return (canonical temp root, canonical descendant) without creating either."""
    if not path.is_absolute():
        raise TrialRefused(f"scratch path must be absolute: {path}")
    if not temp_root.is_absolute():
        raise TrialRefused(f"runner temp root must be absolute: {temp_root}")
    lexical_root = Path(os.path.abspath(temp_root))
    try:
        info = lexical_root.lstat()
    except OSError as exc:
        raise TrialRefused(f"cannot inspect runner temp root {lexical_root}: {exc}") from exc
    if not stat.S_ISDIR(info.st_mode) or _is_redirected(info):
        raise TrialRefused(f"runner temp root must be a non-redirected directory: {lexical_root}")
    root = Path(os.path.realpath(lexical_root))
    lexical_path = Path(os.path.abspath(path))
    real_path = Path(os.path.realpath(lexical_path))
    if not _is_strictly_inside(real_path, root):
        raise TrialRefused(
            f"scratch path must be inside the runner-owned temp directory {root}: {path}"
        )

    # Reject a redirected component on the caller's lexical path as well, even
    # when it resolves to another directory below the same temp root.
    for anchor in dict.fromkeys((lexical_root, root)):
        if not _is_strictly_inside(lexical_path, anchor):
            continue
        current = anchor
        for part in Path(os.path.relpath(lexical_path, anchor)).parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                break
            except OSError as exc:
                raise TrialRefused(f"cannot inspect scratch path {current}: {exc}") from exc
            if _is_redirected(info):
                raise TrialRefused(
                    f"scratch path must not be a symlink or reparse point: {current}"
                )
        return root, real_path
    raise TrialRefused(f"scratch path is not relative to the runner temp root: {path}")


def prepare_observation_path(
    path: Path, temp_root: Path | None = None, *, create: bool = True
) -> Path:
    """Confine the observation output to a fresh directory before any write.

    With ``create=False`` the same checks run without creating the directory, so a
    refusal can still precede every filesystem change.
    """
    candidate = Path(path)
    root, real_parent = confined_scratch_path(
        candidate.parent, temp_root or _observation_temp_root()
    )

    current = root
    for part in real_parent.relative_to(root).parts:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if not create:
                continue
            try:
                os.mkdir(current, 0o700)
            except OSError as exc:
                raise TrialRefused(
                    f"cannot create observation directory {current}: {exc}"
                ) from exc
            continue
        except OSError as exc:
            raise TrialRefused(
                f"cannot inspect observation directory {current}: {exc}"
            ) from exc
        if _is_redirected(info):
            raise TrialRefused(
                f"observation directory must not be a symlink or reparse point: {current}"
            )
        if not stat.S_ISDIR(info.st_mode):
            raise TrialRefused(f"observation directory is not a directory: {current}")
    try:
        fresh = not any(real_parent.iterdir())
    except FileNotFoundError:
        if create:
            raise TrialRefused(f"observation directory disappeared: {real_parent}")
        fresh = True
    except OSError as exc:
        raise TrialRefused(
            f"cannot read observation directory {real_parent}: {exc}"
        ) from exc
    if not fresh:
        raise TrialRefused(
            f"observation directory must be fresh (empty): {real_parent}"
        )
    destination = real_parent / candidate.name
    if os.path.lexists(destination):
        raise TrialRefused(
            f"observation output already exists and will not be overwritten: {destination}"
        )
    return destination


def read_config(repo_root: Path) -> dict[str, Any]:
    return contract.load_config(
        repo_root / "packaging" / "windows" / "Packager.toml",
        repo_root / "Cargo.toml",
    )


def choose_registry_root(
    registry: dict[str, Any],
) -> tuple[str | None, str | None]:
    """Return (cleaned install root, view) only when every present view agrees."""
    parsed: list[tuple[str, contract.WinPath]] = []
    for view in contract.REGISTRY_VIEWS:
        entry = registry.get(view)
        if not isinstance(entry, dict):
            continue
        raw = entry.get("install_location_raw")
        if not isinstance(raw, str) or not raw:
            continue
        try:
            parsed.append(
                (
                    view,
                    contract.unquote_registry_path(raw, f"{view}.InstallLocation"),
                )
            )
        except contract.ContractError:
            return None, None
    if not parsed:
        return None, None
    first_view, first_root = parsed[0]
    if any(not contract.same_path(first_root, root) for _, root in parsed[1:]):
        return None, None
    return str(first_root), first_view


class WindowsBackend:
    """All Windows-only side effects, kept behind a small named interface."""

    def __init__(self, cargo_home: Path | None = None) -> None:
        self.cargo_home = cargo_home or Path(
            os.environ.get("CARGO_HOME") or (Path.home() / ".cargo")
        )

    def os_info(self) -> dict[str, Any]:
        return {
            "platform": platform.system(),
            "machine": platform.machine(),
            "release": platform.release(),
            "python": platform.python_version(),
        }

    def packager_probe(self) -> dict[str, Any]:
        tool = shutil.which("cargo-packager")
        if not tool:
            raise TrialRefused(
                "cargo-packager is not on PATH; install exactly cargo-packager "
                f"{contract.PINNED_PACKAGER_VERSION}"
            )
        try:
            probe = subprocess.run(
                [tool, "--version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=120,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise TrialRefused(f"cannot probe cargo-packager: {exc}") from exc
        return {
            "tool_path": tool,
            "tool_version": probe.stdout.strip(),
            "tool_probe_exit_code": probe.returncode,
        }

    def packaging_inputs(self, repo_root: Path, target: str) -> dict[str, Any]:
        if target not in TARGETS:
            raise TrialRefused(f"target must be one of {TARGETS}, got {target!r}")
        arch = ARCH_SUFFIX[target]
        config = read_config(repo_root)
        expected_name = f"alloto-desktop_{config['version']}_{arch}-setup.exe"
        packaging_root = repo_root / "target" / "packager"
        matches = sorted(packaging_root.glob(f"windows-*/out/{expected_name}"))
        if len(matches) != 1:
            raise TrialRefused(
                f"expected exactly one fresh packaging attempt with {expected_name} under "
                f"{packaging_root}, found {len(matches)}; run the guarded package-windows.ps1 "
                "once on this runner"
            )
        installer = matches[0]
        attempt = installer.parents[1]
        staged = attempt / "bin" / "alloto-desktop.exe"
        if not staged.is_file():
            raise TrialRefused(f"staged packaged binary is missing: {staged}")
        intermediates = attempt.joinpath(*contract.PACKAGER_INTERMEDIATES_PARTS)
        evidence_path = intermediates / contract.EXTERNAL_BUILD_EVIDENCE_NAME
        try:
            external_build = json.loads(evidence_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TrialRefused(
                f"cannot read the external-NSIS rebuild evidence {evidence_path}: {exc}; "
                "run external_nsis.py after the guarded package step"
            ) from exc
        build_errors = contract.external_build_errors(external_build, expected_name)
        if build_errors:
            raise TrialRefused("; ".join(build_errors))
        installer_sha256 = sha256_file(installer)
        if external_build["rebuilt"]["sha256"] != installer_sha256:
            raise TrialRefused(
                "the packaged installer is not the external-compiler rebuild recorded in "
                f"{evidence_path}"
            )
        quarantined = (
            intermediates
            / "nsis"
            / arch
            / contract.CARGO_PACKAGER_BUILT_DIR
            / expected_name
        )
        if not quarantined.is_file() or sha256_file(quarantined) != external_build[
            "cargo_packager_built"
        ]["sha256"]:
            raise TrialRefused(
                f"cargo-packager's own build was not quarantined intact at {quarantined}"
            )
        rendered = intermediates / "nsis" / arch / contract.RENDERED_TEMPLATE_NAME
        if not rendered.is_file() or sha256_file(rendered) != external_build[
            "rendered_template"
        ]["sha256"]:
            raise TrialRefused(
                f"the rendered pinned template does not match the rebuild evidence: {rendered}"
            )
        crate_archives = sorted(
            (self.cargo_home / "registry" / "cache").glob(
                f"*/cargo-packager-{contract.PINNED_PACKAGER_VERSION}.crate"
            )
        )
        if len(crate_archives) != 1:
            raise TrialRefused(
                "expected exactly one cargo-packager "
                f"{contract.PINNED_PACKAGER_VERSION} crate archive under "
                f"{self.cargo_home / 'registry' / 'cache'}, found {len(crate_archives)}"
            )
        templates = sorted(
            (self.cargo_home / "registry" / "src").glob(
                f"*/cargo-packager-{contract.PINNED_PACKAGER_VERSION}/src/package/nsis/installer.nsi"
            )
        )
        if len(templates) != 1:
            raise TrialRefused(
                "expected exactly one cargo-packager "
                f"{contract.PINNED_PACKAGER_VERSION} NSIS template under "
                f"{self.cargo_home / 'registry' / 'src'}, found {len(templates)}"
            )
        return {
            "installer": {
                "path": str(installer),
                "name": installer.name,
                "bytes": installer.stat().st_size,
                "sha256": installer_sha256,
                "staged_binary_path": str(staged),
                "staged_binary_sha256": sha256_file(staged),
            },
            "external_build": external_build,
            "crate_archive_path": str(crate_archives[0]),
            "crate_archive_sha256": sha256_file(crate_archives[0]),
            "template_path": str(templates[0]),
            "template_sha256": sha256_file(templates[0]),
        }

    def nsis_plugin_digests(self, local_app_data: str) -> dict[str, str | None]:
        """Record the observed plugin bytes; never a readiness or match gate.

        The external compiler still needs the files to exist, and that is checked
        by the rebuild. Here a missing or redirected plugin is recorded as None
        instead of refusing, because no reviewed SHA-256 pin exists.
        """
        cache = Path(local_app_data) / ".cargo-packager"
        digests: dict[str, str | None] = {}
        for relative in contract.NSIS_PLUGIN_PINS:
            plugin = cache / relative
            if self.redirected_component(str(plugin)) is not None or not plugin.is_file():
                digests[relative] = None
                continue
            digests[relative] = sha256_file(plugin)
        return digests

    def nsis_preference(self) -> dict[str, Any]:
        """Record the trial-only external compiler policy, never a provenance claim."""
        image = Path(contract.NSIS_IMAGE_MAKENSIS)
        return {
            "preferred_order": ["image", "choco"],
            "image_makensis": contract.NSIS_IMAGE_MAKENSIS,
            "image_present": image.is_file(),
            "choco_package": contract.PINNED_CHOCO_NSIS_PACKAGE,
            "choco_version": contract.PINNED_CHOCO_NSIS_VERSION,
            "cargo_packager_external_input": contract.CARGO_PACKAGER_EXTERNAL_NSIS_SUPPORTED,
            "compiler_selection": contract.EXTERNAL_NSIS_MODE,
        }

    def resolve_known_folder(
        self, folder_id: str = FOLDERID_LOCAL_APPDATA
    ) -> str:
        """Read a real shell Known Folder; never derive it from an environment variable."""
        if os.name != "nt":  # pragma: no cover - main() refuses non-Windows first
            raise TrialRefused(f"{folder_id} requires native Windows")
        import ctypes
        import uuid

        guid = ctypes.create_string_buffer(uuid.UUID(folder_id).bytes_le, 16)
        buffer = ctypes.c_wchar_p()
        result = ctypes.windll.shell32.SHGetKnownFolderPath(
            ctypes.byref(guid), 0, None, ctypes.byref(buffer)
        )
        try:
            if result != 0:
                raise TrialRefused(
                    f"SHGetKnownFolderPath({folder_id}) failed with "
                    f"HRESULT 0x{result & 0xFFFFFFFF:08x}"
                )
            value = buffer.value
        finally:
            ctypes.windll.ole32.CoTaskMemFree(ctypes.cast(buffer, ctypes.c_void_p))
        if not value:
            raise TrialRefused(f"SHGetKnownFolderPath({folder_id}) returned an empty path")
        return os.path.normpath(value)

    def env_local_appdata(self) -> str | None:
        value = os.environ.get("LOCALAPPDATA")
        return value if value else None

    def custom_target(self) -> str:
        temp = os.environ.get("RUNNER_TEMP") or os.environ.get("TEMP")
        if not temp:
            raise TrialRefused("RUNNER_TEMP or TEMP is required for the custom target")
        return os.path.join(temp, "alloto-native-custom-install", "Alloto")

    def path_lexists(self, path: str) -> bool:
        return os.path.lexists(path)

    def redirected_component(self, path: str) -> str | None:
        """Return the first existing symlink/reparse component, or None.

        Canonicalizing alone hides junctions; this walks every existing
        component from the drive root. An unreadable component fails closed.
        """
        candidate = Path(path)
        if not candidate.is_absolute():
            raise TrialRefused(f"expected an absolute path to inspect: {path}")
        current = Path(candidate.anchor)
        for part in candidate.parts[1:]:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                return None
            except OSError as exc:
                raise TrialRefused(f"cannot inspect {current}: {exc}") from exc
            if (
                stat.S_ISLNK(info.st_mode)
                or getattr(info, "st_file_attributes", 0) & REPARSE_POINT_FLAG
                or getattr(info, "st_reparse_tag", 0)
            ):
                return str(current)
        return None

    def redirected_install_paths(self, paths: list[str]) -> list[str]:
        redirected: list[str] = []
        for path in paths:
            found = self.redirected_component(path)
            if found is not None:
                redirected.append(found)
        return redirected

    def start_menu_destinations(self, product_name: str) -> list[str]:
        """Existing native Start Menu Alloto destinations, per-user and common."""
        existing: list[str] = []
        for folder_id in (
            contract.FOLDERID_PROGRAMS,
            contract.FOLDERID_COMMON_PROGRAMS,
        ):
            root = self.resolve_known_folder(folder_id)
            for candidate in contract.start_menu_destinations(root, product_name):
                if self.path_lexists(candidate) and candidate not in existing:
                    existing.append(candidate)
        return existing

    def registry_keys(self) -> dict[str, Any]:
        import winreg

        result: dict[str, Any] = {
            "saved_location_key_exists": False,
            "uninstall_key_exists": False,
            "views": {},
        }
        for label, flag in (
            ("default", 0),
            ("view64", winreg.KEY_WOW64_64KEY),
            ("view32", winreg.KEY_WOW64_32KEY),
        ):
            entry = {
                "saved_location_key_exists": False,
                "uninstall_key_exists": False,
            }
            for key, field in (
                (SAVED_LOCATION_KEY, "saved_location_key_exists"),
                (UNINSTALL_KEY, "uninstall_key_exists"),
            ):
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_CURRENT_USER, key, 0, winreg.KEY_READ | flag
                    ):
                        pass
                except FileNotFoundError:
                    continue
                except OSError as exc:
                    raise TrialRefused(
                        f"cannot inspect HKCU\\{key} in the {label} registry view: {exc}"
                    ) from exc
                entry[field] = True
                result[field] = True
            result["views"][label] = entry
        return result

    def create_witness(
        self, data_parent: str, data_root: str, witness_path: str, payload: bytes
    ) -> None:
        os.mkdir(data_parent)
        os.mkdir(data_root)
        with open(witness_path, "xb") as stream:
            stream.write(payload)

    def snapshot_witness(self, witness_path: str) -> dict[str, Any]:
        path = Path(witness_path)
        if not path.is_file():
            return {"exists": False, "sha256": None, "bytes": None}
        raw = path.read_bytes()
        return {"exists": True, "sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}

    def run_installer(self, installer: str, args: list[str]) -> tuple[int | None, str | None]:
        try:
            result = subprocess.run(
                [installer, *args],
                capture_output=True,
                text=True,
                check=False,
                timeout=INSTALLER_TIMEOUT_SECONDS,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return None, f"{type(exc).__name__}: {exc}"
        return result.returncode, None

    def read_registry_views(self) -> dict[str, dict[str, Any]]:
        import winreg

        views: dict[str, dict[str, Any]] = {}
        for label, flag in (
            ("view64", winreg.KEY_WOW64_64KEY),
            ("view32", winreg.KEY_WOW64_32KEY),
        ):
            entry: dict[str, Any] = {
                "uninstall_key_exists": False,
                "install_location_raw": None,
                "uninstall_string_raw": None,
                "display_version": None,
                "display_name": None,
                "saved_location_key_exists": False,
                "saved_location_raw": None,
            }
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, UNINSTALL_KEY, 0, winreg.KEY_READ | flag
                )
            except FileNotFoundError:
                pass
            else:
                entry["uninstall_key_exists"] = True
                with key:
                    for field, value_name in (
                        ("install_location_raw", "InstallLocation"),
                        ("uninstall_string_raw", "UninstallString"),
                        ("display_version", "DisplayVersion"),
                        ("display_name", "DisplayName"),
                    ):
                        try:
                            value, _ = winreg.QueryValueEx(key, value_name)
                        except FileNotFoundError:
                            continue
                        entry[field] = value if isinstance(value, str) else None
            try:
                key = winreg.OpenKey(
                    winreg.HKEY_CURRENT_USER, SAVED_LOCATION_KEY, 0, winreg.KEY_READ | flag
                )
            except FileNotFoundError:
                pass
            else:
                entry["saved_location_key_exists"] = True
                with key:
                    try:
                        value, _ = winreg.QueryValueEx(key, "")
                    except FileNotFoundError:
                        pass
                    else:
                        entry["saved_location_raw"] = value if isinstance(value, str) else None
            views[label] = entry
        return views

    def snapshot_install_files(self, root: str) -> dict[str, Any]:
        directory = Path(root)
        app = directory / "alloto-desktop.exe"
        uninstaller = directory / "uninstall.exe"
        return {
            "root": root,
            "root_exists": directory.is_dir(),
            "app_exe_exists": app.is_file(),
            "app_exe_sha256": sha256_file(app) if app.is_file() else None,
            "uninstaller_exists": uninstaller.is_file(),
            "uninstaller_sha256": sha256_file(uninstaller) if uninstaller.is_file() else None,
            "uninstaller_modified_ns": (
                uninstaller.stat().st_mtime_ns if uninstaller.is_file() else None
            ),
        }

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)

    def now(self) -> float:
        return time.time()


def _witness_payload(nonce: str) -> bytes:
    document = {
        "synthetic": True,
        "trial": "alloto-windows-native-install-layout",
        "schema": 1,
        "nonce": nonce,
        "note": "Synthetic witness only; never real user data.",
    }
    return (json.dumps(document, indent=2, sort_keys=True) + "\n").encode("utf-8")


def _write_observation(path: Path, observation: dict[str, Any]) -> None:
    payload = (json.dumps(observation, indent=2, sort_keys=True) + "\n").encode("utf-8")
    flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError as exc:
        raise TrialRefused(
            f"observation output already exists and will not be overwritten: {path}"
        ) from exc
    except OSError as exc:
        raise TrialRefused(
            f"cannot create observation output exclusively at {path}: {exc}"
        ) from exc
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(payload)


def run_trial(
    repo_root: Path,
    target: str,
    observation_path: Path,
    backend: Any,
) -> tuple[dict[str, Any], list[str]]:
    """Perform the four silent installs and return (observation, runtime errors)."""
    if target not in TARGETS:
        raise TrialRefused(f"target must be one of {TARGETS}, got {target!r}")
    runner_errors = hosted_runner_errors()
    if runner_errors:
        raise TrialRefused("; ".join(runner_errors))
    observation_path = prepare_observation_path(Path(observation_path), create=False)
    try:
        config = read_config(repo_root)
        known_raw = backend.resolve_known_folder()
        known = contract.parse_windows_path(known_raw, "native FOLDERID_LocalAppData")
        inputs = backend.packaging_inputs(repo_root, target)
        plugin_digests = backend.nsis_plugin_digests(str(known))
        nsis_preference = backend.nsis_preference()
    except (contract.ContractError, OSError) as exc:
        raise TrialRefused(str(exc)) from exc
    digest_errors = contract.packager_digest_errors({**inputs, "nsis_plugin_sha256": plugin_digests})
    if digest_errors:
        raise TrialRefused("; ".join(digest_errors))
    # Plugin digests are observed and logged only. There is no reviewed upstream
    # SHA-256 pin, so the rebuild evidence and the live cache are not required to
    # match; a difference is a logged observation, not a refusal.
    probe = backend.packager_probe()
    probe_errors = contract.packager_probe_errors(probe)
    if probe_errors:
        raise TrialRefused("; ".join(probe_errors))

    env_raw = backend.env_local_appdata()
    custom_raw = backend.custom_target()
    observation_path = prepare_observation_path(Path(observation_path))
    default_root, data_root = contract.derive_roots(known, config["productName"])
    data_parent = data_root.parent
    witness = contract.join_windows(data_root, WITNESS_FILENAME)
    if contract.paths_overlap(default_root, data_root):
        raise TrialRefused(
            f"derived default install root {default_root} overlaps data root {data_root}; "
            "refusing before any write"
        )
    try:
        custom = contract.parse_windows_path(custom_raw, "custom target")
    except contract.ContractError as exc:
        raise TrialRefused(str(exc)) from exc
    if any(character.isspace() for character in custom_raw):
        raise TrialRefused(
            f"custom target must not contain whitespace for a literal /D= argument: {custom_raw!r}"
        )
    if contract.paths_overlap(custom, data_root):
        raise TrialRefused(
            f"custom target {custom} overlaps data root {data_root}; refusing before any write"
        )
    if contract.paths_overlap(custom, default_root):
        raise TrialRefused(
            f"custom target {custom} overlaps the default install root {default_root}; "
            "refusing before any write"
        )

    keys = backend.registry_keys()
    start_menu = backend.start_menu_destinations(config["productName"])
    redirected = backend.redirected_install_paths(
        [str(data_parent), str(default_root), str(custom.parent), str(custom)]
    )
    preconditions = {
        "data_parent_absent": not backend.path_lexists(str(data_parent)),
        "default_install_root_absent": not backend.path_lexists(str(default_root)),
        "custom_target_parent_absent": not backend.path_lexists(str(custom.parent)),
        "custom_target_absent": not backend.path_lexists(str(custom)),
        "alloto_location_key_absent": not keys.get("saved_location_key_exists", True),
        "alloto_uninstall_key_absent": not keys.get("uninstall_key_exists", True),
        "start_menu_destinations_absent": not start_menu,
        "install_paths_not_redirected": not redirected,
    }

    observation: dict[str, Any] = {
        "schema": SCHEMA,
        "synthetic": True,
        "runtime_app_launched": False,
        "target": target,
        "os": backend.os_info(),
        "packager": {
            "tool_path": probe.get("tool_path"),
            "tool_version": probe.get("tool_version"),
            "tool_probe_exit_code": probe.get("tool_probe_exit_code"),
            "crate_archive_path": inputs.get("crate_archive_path"),
            "crate_archive_sha256": inputs.get("crate_archive_sha256"),
            "template_path": inputs.get("template_path"),
            "template_sha256": inputs.get("template_sha256"),
            "nsis_plugin_sha256": plugin_digests,
        },
        "installer": inputs.get("installer"),
        "known_folder": {"folder_id": FOLDERID_LOCAL_APPDATA, "path": known_raw},
        "env_local_appdata": env_raw,
        "nsis_provisioning": {
            **nsis_preference,
            "external_build": inputs.get("external_build"),
            "residual_plugin_gap": contract.NSIS_EXTERNAL_NSIS_BLOCKER,
        },
        "data_root": {"path": str(data_root), "existed_before": False, "created": False},
        "witness": {"path": str(witness), "nonce": None, "initial_sha256": None, "initial_bytes": None},
        "custom_target": custom_raw,
        "start_menu": {"existing": start_menu},
        "redirected_paths": redirected,
        "preconditions": preconditions,
        "steps": [],
    }

    if not all(preconditions.values()):
        observation["aborted"] = "precondition failed: " + ", ".join(
            name for name, passed in preconditions.items() if not passed
        )
        _write_observation(observation_path, observation)
        raise TrialRefused(
            "refusing to touch a host that already has an Alloto install, data or Start "
            "Menu entry, or a redirected install path: "
            + ", ".join(name for name, passed in preconditions.items() if not passed)
        )

    run_errors: list[str] = []
    nonce = secrets.token_hex(16)
    payload = _witness_payload(nonce)
    try:
        backend.create_witness(
            str(data_parent), str(data_root), str(witness), payload
        )
        observation["data_root"]["created"] = True
        initial_sha256 = hashlib.sha256(payload).hexdigest()
        observation["witness"].update(
            {"nonce": nonce, "initial_sha256": initial_sha256, "initial_bytes": len(payload)}
        )
        read_back = backend.snapshot_witness(str(witness))
        if read_back != {
            "exists": True,
            "sha256": initial_sha256,
            "bytes": len(payload),
        }:
            raise TrialRefused(f"witness read-back mismatch: {read_back!r}")

        plan: list[tuple[str, list[str], bool]] = []
        for name, args, settle in STEP_PLAN:
            if args is None:
                args = ["/S", "/NS", f"/D={custom}"]
            plan.append((name, args, settle))

        for name, args, settle in plan:
            if settle:
                backend.sleep(OVERWRITE_SETTLE_SECONDS)
            started = backend.now()
            exit_code, error = backend.run_installer(
                inputs["installer"]["path"], list(args)
            )
            finished = backend.now()
            registry = backend.read_registry_views()
            root_raw, root_view = choose_registry_root(registry)
            install_files = (
                backend.snapshot_install_files(root_raw)
                if root_raw is not None
                else {
                    "root": None,
                    "root_exists": False,
                    "app_exe_exists": False,
                    "app_exe_sha256": None,
                    "uninstaller_exists": False,
                    "uninstaller_sha256": None,
                    "uninstaller_modified_ns": None,
                }
            )
            step = {
                "name": name,
                "args": list(args),
                "exit_code": exit_code,
                "error": error,
                "started_unix": started,
                "finished_unix": finished,
                "registry": registry,
                "observed_install_root": root_raw,
                "observed_registry_view": root_view,
                "install_files": install_files,
                "witness": backend.snapshot_witness(str(witness)),
            }
            observation["steps"].append(step)
            if error is not None or exit_code != 0:
                run_errors.append(
                    f"{name}: installer did not exit 0 (exit {exit_code!r}, error {error!r})"
                )
                break
    except TrialRefused:
        raise
    except Exception as exc:  # keep a diagnostic observation without hiding the failure
        observation["aborted"] = f"{type(exc).__name__}: {exc}"
        run_errors.append(f"trial aborted: {type(exc).__name__}: {exc}")
    finally:
        _write_observation(observation_path, observation)

    observed_names = [step.get("name") for step in observation["steps"]]
    if observed_names != list(contract.STEP_ORDER):
        run_errors.append(
            f"trial completed steps {observed_names!r}, expected {list(contract.STEP_ORDER)!r}"
        )
    return observation, run_errors


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Run the bounded Windows-native NSIS install/overwrite layout trial. "
            "Windows only; writes test data below the native LocalAppData known folder "
            "and installs the freshly packaged unsigned app four times."
        )
    )
    parser.add_argument("--target", required=True, choices=TARGETS)
    parser.add_argument("--observation", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    if not is_windows_host():
        print(
            "FAIL  this trial performs native Windows installs and must run on a fresh "
            "Windows host; refusing on this platform",
            file=sys.stderr,
        )
        return 1
    try:
        observation, run_errors = run_trial(
            REPO_ROOT, args.target, args.observation, WindowsBackend()
        )
    except TrialRefused as exc:
        print(f"REFUSED  {exc}", file=sys.stderr)
        return 1
    for step in observation["steps"]:
        print(
            f"step  {step['name']}: exit {step['exit_code']} root "
            f"{step['observed_install_root']} witness "
            f"{step['witness'].get('sha256')}"
        )
    print(f"observation written: {args.observation}")
    for error in run_errors:
        print(f"FAIL  {error}", file=sys.stderr)
    if run_errors:
        return 1
    print(
        "ok    native observations recorded; run layout_contract.py for the independent "
        "verdict"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
