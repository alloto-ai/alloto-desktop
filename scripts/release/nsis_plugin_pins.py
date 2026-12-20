"""Reviewed SHA-256 pins for the NSIS plugins used by cargo-packager 0.11.8.

cargo-packager 0.11.8 downloads its NSIS toolchain and plugins into the
``cargo-packager`` tool cache. The pinned crate archive pins a SHA-1 for
``nsis_tauri_utils.dll``, but it downloads ``NSIS-ApplicationID.zip`` with no
digest at all. There is therefore no trusted chain to a reviewed SHA-256 for
both plugin binaries in this repository.

``None`` means "not reviewed / not trusted". While any pin is ``None`` the
guarded Windows packaging path and the native trial must refuse before a build
or install; a host may not substitute an unpinned plugin. Resolving a pin
requires a separate, reviewed chain and a provisioning step that verifies the
file before cargo-packager can use it.
"""

from __future__ import annotations

# Paths are relative to the cargo-packager tool cache root
# (``<LocalAppData>\\.cargo-packager`` on Windows).
NSIS_PLUGIN_RELATIVE_PATHS = (
    "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll",
    "NSIS/Plugins/x86-unicode/ApplicationID.dll",
)

NSIS_PLUGIN_PINS: dict[str, str | None] = {
    "NSIS/Plugins/x86-unicode/nsis_tauri_utils.dll": None,
    "NSIS/Plugins/x86-unicode/ApplicationID.dll": None,
}


def unresolved_pins() -> list[str]:
    """Return every plugin path that has no reviewed SHA-256 pin."""
    return [path for path in NSIS_PLUGIN_RELATIVE_PATHS if not NSIS_PLUGIN_PINS.get(path)]


def digest_errors(observed: dict[str, str] | None) -> list[str]:
    """Return every missing or mismatched plugin digest. Pure and deterministic."""
    seen = observed or {}
    errors: list[str] = []
    for path in NSIS_PLUGIN_RELATIVE_PATHS:
        pinned = NSIS_PLUGIN_PINS.get(path)
        if not pinned:
            errors.append(f"no reviewed SHA-256 pin for NSIS plugin {path}")
            continue
        actual = seen.get(path)
        if actual != pinned:
            errors.append(
                f"NSIS plugin {path} digest {actual!r} does not match the pinned {pinned}"
            )
    return errors
