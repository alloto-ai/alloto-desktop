#!/usr/bin/env python3
"""Installed macOS ARM64 manual-overlay / failed-launch recovery trial.

Runs only inside the disposable Tart guest (``TART_CI=1`` is necessary but not
sufficient: it first proves the VirtualMac hardware model,
``kern.hv_vmm_present``, and the mounted Tart runner input task/source identity
before creating any evidence or work directory), against the two unsigned DMGs
produced by ``build_pair.py``. It uses the same isolated install root, isolated
HOME/XDG/TMPDIR roots, and network-deny sandbox as the #51 installed
ordinary-window smoke. It verifies the DMG, mounted executable, and installed
executable SHA-256 digests against the manifest. Separately, it checks the live
PID's installed executable path with ``proc_pidpath`` and verifies window ownership.

Scenarios, in the same guest, account, and APFS volume:
  A. Install the old DMG, launch it with zero arguments from the installed
     path, prove its PID/executable/window/bundle version, stop it, replace the
     SAME installed path with the new DMG, launch the new version, prove it,
     then stop it. The isolated state inventory is recorded before and after;
     the historical builds have no ordinary preference provider, so this can
     only prove replacement, launch, and the missing-state baseline.
  B. Repeat with a controlled first-launch failure of the new installed copy
     (the installed executable is replaced by an exit-23 stub after the
     authentic new bundle is mounted and verified). Then restore the verified
     old bundle to the same install path and prove the old version launches
     again with the same isolated state inventory.

The harness does not install into /Applications, supply any credential or use
a production update source or gateway. With a preferences plan, it exercises
the disposable guest's approved native record and adjusts the guest Dock for
GUI geometry. The product sandbox constrains the launched subprocess, not
independent guest services. The historical profile's network denial is checked
with an IPv4/IPv6 loopback control (external network paths are not tested).

Usage (inside the guest):
    python3 scripts/upgrade-tests/macos-overlay/guest_trial.py \
      --manifest target/macos-overlay-input/manifest.json
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import plistlib
import platform
import pwd
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time
import traceback
from contextlib import contextmanager
from pathlib import Path

CHUNK = 1024 * 1024
FULL_SHA = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
SANDBOX_EXEC = Path("/usr/bin/sandbox-exec")
HDIUTIL = Path("/usr/bin/hdiutil")
DITTO = Path("/usr/bin/ditto")
SCREENCAPTURE = Path("/usr/sbin/screencapture")
XCRUN = Path("/usr/bin/xcrun")
SIPS = Path("/usr/bin/sips")
SHASUM = Path("/usr/bin/shasum")
DF = Path("/bin/df")
PS = Path("/bin/ps")
LSOF = Path("/usr/sbin/lsof")
DISKUTIL = Path("/usr/sbin/diskutil")
SYSCTL = Path("/usr/sbin/sysctl")
DEFAULTS = Path("/usr/bin/defaults")
KILLALL = Path("/usr/bin/killall")
TART_SHARED = Path("/Volumes/My Shared Files")
TART_JOB_ID = re.compile(r"\d{8}T\d{6}-[0-9a-f]{8}")
# The account home and the products' approved preferences live on the APFS Data
# volume behind the firmlink, not on the sealed read-only system snapshot at /.
DATA_VOLUME = Path("/System/Volumes/Data")
LOCAL_MOUNT_DEVICE = re.compile(r"/dev/disk\d+(?:s\d+)+")
# The approved production location, relative to the effective account home that
# Darwin's account database returns (not HOME). The runner refuses a plan that
# names any other path.
APPROVED_PREFERENCES_COMPONENTS = ["Library", "Application Support", "Alloto", "desktop", "preferences"]
# Relative to ~/Library/Application Support, these are the only product paths the
# native persistence scenario may create. Everything else remains an unexpected
# real-home write.
EXPECTED_NATIVE_ALLOTO_ENTRIES = {
    "desktop",
    "desktop/preferences",
    "desktop/.preferences.lock",
}
EXPECTED_NATIVE_APP_SUPPORT_ENTRIES = {
    "Alloto",
    *(f"Alloto/{entry}" for entry in EXPECTED_NATIVE_ALLOTO_ENTRIES),
}
# The native Alloto inventory is bounded. A tree larger than this fails
# closed instead of being silently pruned to a prefix; only the four paths above
# are ever allowed, so any bound above a handful is already generous.
NATIVE_APP_SUPPORT_LIMIT = 64
PREFERENCES_PLAN_KIND = "alloto-macos-overlay-preferences-plan"
LAYOUT_VERSION = 1
PREFERENCES_LIMIT = 1024 * 1024
# The old ordinary window opens at 1080x733, which clips the language row's
# "Currently using" line and the About version at the bottom. Extend the window
# below the menu bar before reading Settings, and retry an exact sidebar/title
# label from a high-resolution crop that excludes the leading icon glyph. The
# crop is only a retry mechanism: evidence still requires the plan's exact text.
TITLE_CROP_LEFT_FRACTION = 0.03
TITLE_CROP_RIGHT_FRACTION = 0.30
TITLE_CROP_SCALE = 6
ROW_CROP_SCALE = 4
START = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class TrialError(Exception):
    pass


def fail(message: str) -> None:
    raise TrialError(message)


def sha256_file(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(CHUNK):
            value.update(chunk)
    return value.hexdigest()


def sha256_file_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def result(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120,
           cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True,
                              timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"command could not run: {' '.join(command)}: {exc}")


def must(command: list[str], *, env: dict[str, str] | None = None, timeout: int = 120,
         cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    completed = result(command, env=env, timeout=timeout, cwd=cwd)
    if completed.returncode != 0:
        fail(f"command failed ({completed.returncode}): {' '.join(command)}\n"
             f"stdout tail:\n{completed.stdout[-2000:]}\nstderr tail:\n{completed.stderr[-2000:]}")
    return completed


def within(root: Path, candidate: Path, label: str) -> Path:
    root = root.resolve()
    path = candidate.resolve()
    if path != root and root not in path.parents:
        fail(f"{label} escapes the disposable root: {path}")
    return path


def regular_file(path: Path, label: str) -> Path:
    if path.is_symlink() or not path.is_file():
        fail(f"{label} is missing, not regular, or a symlink: {path}")
    if path.stat().st_size == 0:
        fail(f"{label} is empty: {path}")
    return path


def read_plist(path: Path) -> dict:
    with path.open("rb") as stream:
        return plistlib.load(stream)


def sysctl_value(name: str) -> str:
    return must([str(SYSCTL), "-n", name], timeout=20).stdout.strip()


def verify_disposable_tart_runner() -> dict:
    """Positively prove the disposable Tart runner clone before any write.

    ``TART_CI=1`` is only an environment variable; a real host Mac with that
    variable set must be rejected before the trial creates evidence or work
    directories. The positive chain is the Apple Virtualization hardware model,
    ``kern.hv_vmm_present``, and the Tart runner's mounted input task plus the
    extracted source manifest for this job.
    """
    if os.environ.get("TART_CI") != "1":
        fail("this trial only runs inside the disposable Tart guest (TART_CI=1)")
    if sys.platform != "darwin" or platform.machine() != "arm64":
        fail("this trial requires native macOS arm64")
    if not SANDBOX_EXEC.is_file():
        fail("sandbox-exec is unavailable")
    virtual = sysctl_value("kern.hv_vmm_present")
    model = sysctl_value("hw.model")
    if virtual != "1":
        fail(f"not running in a virtual machine: kern.hv_vmm_present={virtual!r}")
    if not model.startswith("VirtualMac"):
        fail(f"not running in an Apple Virtualization guest: hw.model={model!r}")
    if TART_SHARED.is_symlink() or not TART_SHARED.is_dir() or not os.path.ismount(TART_SHARED):
        fail(f"the Tart shared-directory volume is not mounted at {TART_SHARED}")
    task = json.loads(regular_file(TART_SHARED / "inputs" / "task.json",
                                   "Tart runner task").read_text(encoding="utf-8"))
    job = task.get("job") if isinstance(task, dict) else None
    if not isinstance(job, str) or TART_JOB_ID.fullmatch(job) is None:
        fail(f"unexpected Tart runner job identifier: {job!r}")
    if not isinstance(task.get("command"), list) or not task["command"] or not all(
            isinstance(value, str) for value in task["command"]):
        fail("the Tart runner task has no command vector")
    source_value = os.environ.get("TART_CI_SOURCE_DIR")
    artifacts_value = os.environ.get("TART_CI_ARTIFACTS_DIR")
    if not source_value or not artifacts_value:
        fail("TART_CI_SOURCE_DIR and TART_CI_ARTIFACTS_DIR must be set by the Tart runner")
    source = Path(source_value).resolve()
    artifacts = Path(artifacts_value).resolve()
    if not source.is_dir() or not artifacts.is_dir():
        fail("TART_CI_SOURCE_DIR and TART_CI_ARTIFACTS_DIR must be existing directories")
    expected_source = (Path.home() / "ci-work" / job).resolve()
    if source != expected_source:
        fail(f"source root {source} is not the Tart runner job root {expected_source}")
    expected_artifacts = (TART_SHARED / "artifacts").resolve()
    if artifacts != expected_artifacts:
        fail(f"artifacts root {artifacts} is not the Tart runner shared artifacts directory")
    source_manifest = json.loads(regular_file(source / ".tart-ci-source.json",
                                             "Tart runner source manifest")
                                 .read_text(encoding="utf-8"))
    commit = os.environ.get("TART_CI_SOURCE_COMMIT", "")
    if not commit or source_manifest.get("commit") != commit:
        fail(f"source commit witness mismatch: env {commit!r}, "
             f"runner copy {source_manifest.get('commit')!r}")
    return {
        "tart_ci": os.environ.get("TART_CI"),
        "vm": {"hv_vmm_present": virtual, "hw_model": model, "platform": platform.platform()},
        "shared_volume": str(TART_SHARED),
        "job": job,
        "source_root": str(source),
        "artifacts_root": str(artifacts),
        "source_commit": commit,
        "task_command": task["command"],
        "proof": "VirtualMac hardware model + hv_vmm_present=1 + the mounted Tart runner "
                 "input task and source manifest for this job; checked before any guest write",
    }


def process_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def proc_pidpath(pid: int) -> str:
    libsystem = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
    buffer = ctypes.create_string_buffer(4096)
    libsystem.proc_pidpath.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32]
    libsystem.proc_pidpath.restype = ctypes.c_int
    size = libsystem.proc_pidpath(pid, buffer, len(buffer))
    if size <= 0:
        fail(f"proc_pidpath failed for pid {pid}")
    return buffer.value.decode("utf-8", "surrogateescape")


def lsof_text_path(pid: int) -> str | None:
    completed = result([str(LSOF), "-nP", "-a", "-p", str(pid), "-d", "txt", "-Fn"], timeout=20)
    if completed.returncode != 0:
        return None
    for line in completed.stdout.splitlines():
        if line.startswith("n") and line[1:].startswith("/"):
            return line[1:]
    return None


def tree_fingerprint(base: Path, *, max_depth: int = 3,
                     content: bool = False) -> dict:
    """Fingerprint a tree; ``content=True`` hashes every regular file too.

    The historical metadata-only view is kept for #63/#90/#105 evidence. A
    signed-bundle integrity decision must opt in to content so a same-size,
    same-mtime rewrite cannot pass unnoticed.
    """
    base = Path(base)
    if not base.exists():
        return {"exists": False, "count": 0, "sha256": None, "entries": [],
                "root": None}
    if base.is_symlink() or not base.is_dir():
        fail(f"fingerprint root is not a real directory: {base}")
    root_info = base.stat()
    entries: list[str] = []
    for current, dirs, files in os.walk(base, followlinks=False):
        current_path = Path(current)
        try:
            relative = current_path.relative_to(base)
        except ValueError:
            fail(f"walk escaped the fingerprint root: {current}")
        depth = len(relative.parts)
        dirs.sort()
        files.sort()
        if depth >= max_depth:
            dirs[:] = []
        for name in [*dirs, *files]:
            path = current_path / name
            info = path.lstat()
            detail = ""
            if content:
                if stat.S_ISREG(info.st_mode):
                    detail = "|" + sha256_file(path)
                elif stat.S_ISLNK(info.st_mode):
                    target = os.readlink(path).encode("utf-8", "surrogateescape")
                    detail = "|" + hashlib.sha256(target).hexdigest()
                else:
                    detail = "|-"
            entries.append(
                f"{path.relative_to(base)}|{stat.S_IFMT(info.st_mode):o}|"
                f"{info.st_mode & 0o777:o}|{info.st_size}|{info.st_mtime_ns}"
                f"{detail}"
            )
    encoded = json.dumps(entries, separators=(",", ":")).encode()
    return {
        "exists": True,
        "count": len(entries),
        "sha256": hashlib.sha256(encoded).hexdigest(),
        "entries": entries[:300],
        "root": {"device": root_info.st_dev, "inode": root_info.st_ino},
    }


def regular_file_count(section: dict) -> int:
    """Count regular-file entries in a tree_fingerprint section.

    Directory entries are deliberately excluded: the harness itself creates the
    empty XDG directories, which must not be mistaken for persisted settings.
    """
    return sum(1 for entry in section["entries"] if entry.split("|", 2)[1] == "100000")


def parse_df_mount(output: str, path: Path) -> tuple[str, Path]:
    """Resolve the actual mount behind an APFS firmlink from ``df -P``.

    ``df`` reports the Data volume for the account home even though the path
    still starts with ``/Users``. ``diskutil`` then needs that mount point, not
    the arbitrary directory, so the two steps are deliberately separate.
    """
    lines = output.splitlines()
    if len(lines) != 2:
        fail(f"df did not report exactly one mount for {path}: {output!r}")
    fields = lines[1].split(maxsplit=5)
    if (len(fields) != 6 or not fields[5].startswith("/")
            or LOCAL_MOUNT_DEVICE.fullmatch(fields[0]) is None):
        fail(f"df did not report a local disk mount for {path}: {lines[1]!r}")
    return fields[0], Path(fields[5])


def parse_volume(plist_bytes: bytes, mount: Path) -> dict:
    try:
        volume = plistlib.loads(plist_bytes)
    except Exception as exc:
        fail(f"diskutil returned an unreadable volume record for {mount}: {exc}")
    if not isinstance(volume, dict) or volume.get("MountPoint") != str(mount):
        fail(f"diskutil did not describe the mount {mount}")
    filesystem = str(volume.get("FilesystemType", "")) or str(volume.get("FilesystemName", ""))
    if filesystem.lower() != "apfs":
        fail(f"the volume at {mount} is not APFS: {filesystem!r}")
    node = volume.get("DeviceNode")
    if not isinstance(node, str) or LOCAL_MOUNT_DEVICE.fullmatch(node) is None:
        fail(f"the volume at {mount} has no local disk device node: {node!r}")
    container = volume.get("APFSContainerReference")
    if not isinstance(container, str) or re.fullmatch(r"disk\d+", container) is None:
        fail(f"the volume at {mount} reports no APFS container: {container!r}")
    return volume


def account_data_volume_record(account_home: Path, df_output: str,
                               data_bytes: bytes, root_bytes: bytes) -> dict:
    """Prove the account home is on the Data volume, not the sealed root.

    A preference file can only be attributed to the disposable account if it
    is on the same local APFS Data volume as that account's home. Checking only
    ``/`` would validate the sealed system snapshot instead.
    """
    device, mount = parse_df_mount(df_output, account_home)
    if mount != DATA_VOLUME:
        fail(f"the account home {account_home} is not on the APFS Data volume "
             f"{DATA_VOLUME}; df reported {mount}")
    data_volume = parse_volume(data_bytes, mount)
    if data_volume.get("DeviceNode") != device:
        fail(f"diskutil did not confirm the Data volume device {device}")
    root_volume = parse_volume(root_bytes, Path("/"))
    if root_volume.get("DeviceNode") == data_volume.get("DeviceNode"):
        fail("the account home resolves to the sealed root volume instead of the Data volume")
    if data_volume.get("APFSContainerReference") != root_volume.get("APFSContainerReference"):
        fail("the Data volume and the sealed root are not in the same APFS container")
    return {
        "mount_point": str(mount),
        "device": data_volume.get("DeviceNode"),
        "filesystem_type": data_volume.get("FilesystemType"),
        "filesystem_name": data_volume.get("FilesystemName"),
        "volume_name": data_volume.get("VolumeName"),
        "apfs_container": data_volume.get("APFSContainerReference"),
        "apfs": True,
        "account_home": str(account_home),
        "sealed_root": {
            "mount_point": "/",
            "device": root_volume.get("DeviceNode"),
            "volume_name": root_volume.get("VolumeName"),
        },
        "not_sealed_root": True,
    }


def normalize_label(text: str) -> str:
    """The only normalization accepted when comparing a label to OCR text.

    Leading and trailing whitespace is trimmed and the remainder is Unicode
    casefolded. Nothing else is folded: no substring search, no internal
    whitespace collapse, no punctuation stripping, and no glyph or locale
    substitution. A label therefore has to be read as the whole OCR line, modulo
    case and surrounding spaces, or it is not evidence.
    """
    return text.strip().casefold()


def find_exact_text(entries: list[dict], labels: list[str]) -> dict | None:
    """Return only an exact, trimmed OCR text match.

    Fuzzy or script-wide matching can make a Chinese glyph sequence stand in for
    the requested English text (or the reverse), so language evidence uses this
    helper instead of the ordinary navigation matcher. See
    :func:`normalize_label` for the complete normalization.
    """
    wanted = {normalize_label(label) for label in labels}
    for entry in entries:
        if normalize_label(entry.get("text", "")) in wanted:
            return entry
    return None


def missing_exact_markers(entries: list[dict], markers: list[str]) -> list[str]:
    observed = {normalize_label(entry.get("text", "")) for entry in entries}
    return [marker for marker in markers if normalize_label(marker) not in observed]


def title_crop_region(width: int, height: int) -> dict[str, int]:
    """Crop the sidebar text column without the leading icon glyph.

    A full-window OCR pass can read ``Settings`` as ``Settinas`` when the text
    is only a few pixels high. Cropping the left column and upscaling it is a
    bounded retry; it does not change the exact label required below.
    """
    left = max(0, min(width - 1, round(width * TITLE_CROP_LEFT_FRACTION)))
    right = max(left + 1, min(width, round(width * TITLE_CROP_RIGHT_FRACTION)))
    return {"x": left, "y": 0, "width": right - left, "height": height}


def row_crop_region(candidate: dict, width: int, height: int) -> dict[str, int]:
    """Crop a bounded band around one OCR row-label candidate.

    A full-window OCR pass can merge the leading icon glyph and drop spaces in
    a Chinese row label. This crop is only used to locate and read that row for
    the click; the persisted native field still has to match exactly.
    """
    left = max(0, round(candidate["x"] - 24))
    right = min(width, round(candidate["x"] + candidate["width"] + 64))
    top = max(0, round(candidate["y"] - 16))
    bottom = min(height, round(candidate["y"] + candidate["height"] + 24))
    return {"x": left, "y": top, "width": max(1, right - left),
            "height": max(1, bottom - top)}


def crop_entries_to_source(entries: list[dict], region: dict[str, int],
                           scale: int) -> list[dict]:
    """Translate crop-relative OCR pixels back to the original window image."""
    translated: list[dict] = []
    for entry in entries:
        copy = dict(entry)
        for key in ("x", "y", "width", "height"):
            if isinstance(copy.get(key), (int, float)):
                copy[key] = round(copy[key] / scale, 1)
        copy["x"] = round(copy["x"] + region["x"], 1)
        copy["y"] = round(copy["y"] + region["y"], 1)
        translated.append(copy)
    return translated


def preference_transition(before: dict | None, after: dict, field: str,
                          value: object) -> dict:
    """Require an actual persisted field transition, not just a final value."""
    observed = after["values"].get(field)
    if observed != value:
        fail(f"persisted {field}={observed!r}, expected {value!r}")
    previous = None if before is None else before["values"].get(field)
    if previous == value:
        fail(f"no distinct persisted transition for {field}: still {value!r}")
    if before is not None and before["sha256"] == after["sha256"]:
        fail(f"the persisted preferences file did not change across the {field} edit")
    return {
        "field": field,
        "from": "absent" if before is None else previous,
        "to": value,
        "before_sha256": None if before is None else before["sha256"],
        "after_sha256": after["sha256"],
        "bytes_changed": True,
    }


def real_home_watch() -> dict:
    home = Path.home()
    watched = {
        "Application Support": tree_fingerprint(home / "Library" / "Application Support", max_depth=2),
        "Preferences": tree_fingerprint(home / "Library" / "Preferences", max_depth=2),
        "Caches": tree_fingerprint(home / "Library" / "Caches", max_depth=2),
        "Keychains": tree_fingerprint(home / "Library" / "Keychains", max_depth=1),
    }
    keychain = home / "Library" / "Keychains" / "login.keychain-db"
    if keychain.exists() and not keychain.is_symlink():
        info = keychain.stat()
        watched["login.keychain-db"] = {
            "size": info.st_size,
            "mtime_ns": info.st_mtime_ns,
            "mode": info.st_mode & 0o777,
        }
    return watched


def alloto_named(entries: list[str]) -> list[str]:
    lowered = ("alloto", "ai.alloto.desktop")
    return [entry for entry in entries if any(name in entry.lower() for name in lowered)]


def expected_native_app_support_entry(entry: str, persistence: bool) -> bool:
    """Allow only the approved native persistence paths under Application Support."""
    if not persistence:
        return False
    relative = entry.split("|", 1)[0]
    return relative in EXPECTED_NATIVE_APP_SUPPORT_ENTRIES


def native_alloto_inventory(root: Path, *, allowed: set[str], limit: int) -> dict:
    """Read the complete native Alloto tree and fail closed on anything else.

    Unlike :func:`tree_fingerprint`, this walk is not truncated to a prefix and
    does not prune at a depth: an unexpected directory is an entry, so it is
    reported and refused rather than hidden. The walk never follows a symlink,
    and a symlink is itself refused. ``limit`` bounds the number of entries; a
    larger tree fails instead of returning partial evidence.
    """
    root = Path(root)
    if not root.exists() and not root.is_symlink():
        return {"root": str(root), "exists": False, "allowed": sorted(allowed),
                "limit": limit, "count": 0, "enforced": True, "entries": []}
    if root.is_symlink() or not root.is_dir():
        fail(f"native Alloto root is not a real directory: {root}")
    entries: list[dict] = []
    pending = [root]
    while pending:
        current = pending.pop()
        with os.scandir(current) as iterator:
            for item in iterator:
                relative = Path(item.path).relative_to(root).as_posix()
                if len(entries) >= limit:
                    fail(f"native Alloto Application Support inventory exceeded its "
                         f"{limit}-entry bound at {relative}")
                if item.is_symlink():
                    fail(f"native Alloto Application Support contains a symlink: {relative}")
                info = item.stat(follow_symlinks=False)
                if relative not in allowed:
                    fail(f"native Alloto Application Support contains an unexpected path: "
                         f"{relative}")
                entries.append({
                    "path": relative,
                    "type": stat.S_IFMT(info.st_mode),
                    "mode": f"{stat.S_IMODE(info.st_mode):04o}",
                    "size": info.st_size,
                    "mtime_ns": info.st_mtime_ns,
                })
                if stat.S_ISDIR(info.st_mode):
                    pending.append(Path(item.path))
    entries.sort(key=lambda entry: entry["path"])
    return {"root": str(root), "exists": True, "allowed": sorted(allowed),
            "limit": limit, "count": len(entries), "enforced": True,
            "entries": entries}


def keychain_churn_observation(before: object, after: object) -> dict | None:
    """Report login-keychain metadata churn without attributing it to the product.

    The same disposable image changed this metadata during a 420-second idle
    control with no product launch, so a change during the trial is consistent
    with background guest churn and its cause is undetermined.
    """
    if before == after:
        return None
    return {
        "before": before,
        "after": after,
        "changed": True,
        "attribution": "undetermined",
        "interpretation": "consistent with background guest churn; the same disposable "
                          "image changed this metadata during an idle control with no "
                          "product launch, so the product is not identified as the cause",
        "idle_control": "alloto-login-keychain-idle-control (420 seconds, no launch)",
    }


def sandbox_profile(root: Path, real_home: Path, *, native: bool) -> str:
    """Constrain direct subprocess writes and deny access to known credential stores."""
    def quote(path: Path | str) -> str:
        return json.dumps(str(path), ensure_ascii=False)

    keychains = [real_home / "Library/Keychains", Path("/Library/Keychains"),
                 Path("/private/var/root/Library/Keychains"), Path("/private/var/db/Keychains"),
                 Path("/private/var/Keychains")]
    keychains += [DATA_VOLUME / path.relative_to("/") for path in keychains]
    keychains.append(Path("/System/Library/Keychains"))
    system_key = Path("/private/var/db/SystemKey")

    writes = ['(allow file-write* (subpath "/private/var/folders"))']
    if native:
        preferences = real_home.joinpath(*APPROVED_PREFERENCES_COMPONENTS)
        # The store uses an atomic sibling temporary, not an unrestricted desktop subtree.
        # SBPL regex literals preserve backslashes, unlike SBPL path strings.
        prefix = re.escape(str(preferences.parent)).replace(r"\ ", " ").replace('"', r'\"')
        writes = [
            *(f'(allow file-write* (literal {quote(path)}))'
              for path in (preferences.parent.parent, preferences.parent, preferences,
                           preferences.with_name(".preferences.lock"))),
            f'(allow file-write* (regex #"^{prefix}/[.]preferences[.]tmp-[0-9]+-[0-9]+$"))',
        ]
    return "\n".join([
        "(version 1)",
        "(allow default)",
        "(deny network-outbound)",
        "(deny network-inbound)",
        "(deny file-write*)",
        f'(allow file-write* (subpath {quote(root)}))',
        '(allow file-write* (literal "/dev/null"))',
        *writes,
        *(f'(deny {action} (subpath {quote(path)}))'
          for path in keychains for action in ("file-read*", "file-write*")),
        *(f'(deny {action} (literal {quote(path)}))'
          for path in (system_key, DATA_VOLUME / system_key.relative_to("/"))
          for action in ("file-read*", "file-write*")),
        # Block these lookups as well as the direct file operations above.
        *(f'(deny mach-lookup (global-name "{name}"))'
          for name in ("com.apple.securityd", "com.apple.trustd", "com.apple.trustd.agent")),
        *(f'(deny file-read* (subpath {quote(real_home / path)}))'
          for path in (".claude", ".codex", ".config", "Library/Application Support/Claude",
                       "Library/Application Support/Claude-3p")),
    ]) + "\n"


def isolated_sandbox_profile(root: Path, real_home: Path) -> str:
    return sandbox_profile(root, real_home, native=False)


def native_sandbox_profile(root: Path, real_home: Path) -> str:
    return sandbox_profile(root, real_home, native=True)


class Trial:
    def __init__(self, args: argparse.Namespace) -> None:
        self.tart_runner = verify_disposable_tart_runner()
        self.source = Path(self.tart_runner["source_root"]).resolve()
        self.artifacts = Path(self.tart_runner["artifacts_root"]).resolve()
        self.evidence_dir = (self.artifacts / "macos-overlay-trial").resolve()
        if self.evidence_dir.exists():
            fail(f"evidence directory already exists: {self.evidence_dir}")
        self.evidence_dir.mkdir(mode=0o700)
        self.logs_dir = self.evidence_dir / "logs"
        self.logs_dir.mkdir(mode=0o700)
        self.shots_dir = self.evidence_dir / "screenshots"
        self.shots_dir.mkdir(mode=0o700)
        self.evidence: dict = {
            "schema": 1,
            "kind": "alloto-macos-overlay-installed-trial",
            "started_at": START,
            "result": "running",
            "guest": {"tart_runner": self.tart_runner},
            "inputs": {},
            "scenario_replace_and_launch": {},
            "scenario_failed_first_launch_recovery": {},
            "scenario_persistence_upgrade": {},
            "scenario_persistence_failed_recovery": {},
            "isolation": {"product_sandbox_scope":
                          "Launched subprocess: direct file operations, network rules, and "
                          "the named Mach lookups. Independent guest services, including "
                          "cfprefsd, and the harness's GUI helpers are outside this sandbox."},
            "non_claims": [],
        }
        self.lines: list[str] = []
        self.children: set[int] = set()
        self.processes: dict[int, subprocess.Popen] = {}
        self.mounts: list[Path] = []
        self.account_volume: dict | None = None
        self.phase_screenshots: dict[str, dict] = {}
        self.prepared_windows: dict[int, dict] = {}
        self.title_crops: list[dict] = []
        self.gui_environment: dict | None = None
        self.persist_baseline: dict | None = None
        self.persist_baseline_bytes: bytes | None = None
        self.persist_upgrade_digest: str | None = None
        self.manifest_path = within(self.source, Path(args.manifest), "manifest")
        self.manifest = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        self._validate_inputs()
        self.preferences_plan = self.manifest.get("preferences")
        self.native_home = Path(pwd.getpwuid(os.geteuid()).pw_dir)
        if (self.native_home.anchor != "/" or self.native_home == Path("/")
                or ".." in self.native_home.parts):
            fail(f"the effective account home is not a usable absolute path: {self.native_home}")
        self.native_preferences = self.native_home.joinpath(*APPROVED_PREFERENCES_COMPONENTS)
        if self.preferences_plan is not None:
            self._validate_preferences_plan()
        self.root = Path(tempfile.mkdtemp(prefix="alloto-overlay-trial-",
                                          dir=str(Path.home() / "ci-work"))).resolve()
        if shutil.disk_usage(self.root).free < 20 * 1024 * 1024 * 1024:
            fail("less than 20 GiB free in the disposable trial root")
        for name in ("Applications", "home", "tmp", "cwd", "mnt", "backup", "logs"):
            (self.root / name).mkdir(mode=0o700)
        for name in ("config", "cache", "data", "state"):
            (self.root / "app-state" / name).mkdir(mode=0o700, parents=True)
        self.swift_cache = self.root / "swift-cache"
        self.swift_cache.mkdir(mode=0o700)
        self.profile = self.root / "deny-network.sb"
        real_home = self.native_home
        self.profile.write_text(isolated_sandbox_profile(self.root, real_home),
                                encoding="utf-8")
        # Native-persistence launches use the disposable guest account's real
        # home so the product resolves the approved path through getpwuid.
        self.native_profile = self.root / "native-restricted.sb"
        self.native_profile.write_text(native_sandbox_profile(self.root, real_home),
                                       encoding="utf-8")
        self.foreground_helper = regular_file(
            self.source / "scripts" / "release" / "macos-window-foreground.swift",
            "foreground window helper",
        )
        self.window_helper = regular_file(
            self.source / "scripts" / "release" / "macos-window-id.swift",
            "window id helper",
        )
        self.minimum_check = regular_file(
            self.source / "scripts" / "check-macos-minimum.sh", "minimum OS check",
        )
        here = Path(__file__).resolve().parent
        self.bounds_helper = regular_file(here / "macos-window-bounds.swift",
                                          "window bounds helper")
        self.resize_helper = regular_file(here / "macos-window-resize.swift",
                                          "window resize helper")
        self.crop_helper = regular_file(here / "macos-image-crop.swift", "image crop helper")
        self.ocr_helper = regular_file(here / "macos-ocr-text.swift", "OCR helper")
        self.input_helper = regular_file(here / "macos-input.swift", "input helper")
        self.ax_helper = regular_file(here / "macos-ax-tree.swift", "AX helper")
        self.evidence["inputs"] = {
            "manifest": str(self.manifest_path),
            "manifest_sha256": sha256_file(self.manifest_path),
            "guest_trial_sha256": sha256_file(Path(__file__).resolve()),
            "foreground_helper_sha256": sha256_file(self.foreground_helper),
            "window_helper_sha256": sha256_file(self.window_helper),
            "minimum_check_sha256": sha256_file(self.minimum_check),
            "window_bounds_helper_sha256": sha256_file(self.bounds_helper),
            "window_resize_helper_sha256": sha256_file(self.resize_helper),
            "image_crop_helper_sha256": sha256_file(self.crop_helper),
            "ocr_helper_sha256": sha256_file(self.ocr_helper),
            "input_helper_sha256": sha256_file(self.input_helper),
            "ax_helper_sha256": sha256_file(self.ax_helper),
            "manifest_copy": "manifest.json",
        }
        shutil.copyfile(self.manifest_path, self.evidence_dir / "manifest.json")
        os.chmod(self.evidence_dir / "manifest.json", 0o600)

    def _validate_inputs(self) -> None:
        if self.manifest.get("kind") != "alloto-macos-overlay-inputs":
            fail(f"unexpected manifest kind: {self.manifest.get('kind')!r}")
        seen: set[str] = set()
        for side in ("old", "new"):
            info = self.manifest.get(side)
            if not isinstance(info, dict):
                fail(f"manifest has no {side} object")
            version = info.get("version")
            if not isinstance(version, str) or not re.fullmatch(r"\d+\.\d+\.\d+", version):
                fail(f"{side} version is not semver: {version!r}")
            commit = info.get("commit")
            if not isinstance(commit, str) or not FULL_SHA.fullmatch(commit):
                fail(f"{side} commit is not a full git object id: {commit!r}")
            digest = info.get("dmg_sha256")
            executable = info.get("app_executable_sha256")
            for label, value in (("dmg_sha256", digest), ("app_executable_sha256", executable)):
                if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
                    fail(f"{side} {label} is not a lowercase SHA-256: {value!r}")
            dmg_name = info.get("dmg")
            if not isinstance(dmg_name, str) or "/" in dmg_name or dmg_name in ("", ".", ".."):
                fail(f"{side} DMG name is not a plain filename: {dmg_name!r}")
            dmg = within(self.source, self.manifest_path.parent / dmg_name, f"{side} DMG")
            if sha256_file(regular_file(dmg, f"{side} DMG")) != digest:
                fail(f"{side} DMG checksum does not match the manifest")
            if digest in seen:
                fail("old and new DMG digests must differ")
            seen.add(digest)
        if self.manifest["old"]["version"] == self.manifest["new"]["version"]:
            fail("old and new versions must differ")
        if self.manifest["old"]["commit"] == self.manifest["new"]["commit"]:
            fail("old and new commits must differ")

    def _validate_preferences_plan(self) -> None:
        plan = self.preferences_plan
        if not isinstance(plan, dict):
            fail("manifest preferences plan is not an object")
        if plan.get("kind") != PREFERENCES_PLAN_KIND:
            fail(f"unexpected preferences plan kind: {plan.get('kind')!r}")
        if plan.get("schema") != LAYOUT_VERSION:
            fail(f"unexpected preferences plan schema: {plan.get('schema')!r}")
        if plan.get("path_from_account_home") != APPROVED_PREFERENCES_COMPONENTS:
            fail("the preferences plan path is not the approved account-home path "
                 f"{APPROVED_PREFERENCES_COMPONENTS!r}")
        if plan.get("file_format") != "key-value-v1":
            fail(f"unsupported preferences file format: {plan.get('file_format')!r}")
        support = plan.get("support")
        if not isinstance(support, str) or not support:
            fail("the preferences plan has no support identifier")
        for side in ("old", "new"):
            if self.manifest[side].get("preferences_support") != support:
                fail(f"the {side} package does not declare the plan's preferences support {support!r}")
        known_keys = {"version", "language", "sync_new_models", "auto_update", "remember_key",
                      "selected_model", "target_scope"}
        expected = plan.get("expected_keys")
        if (not isinstance(expected, list) or not all(isinstance(key, str) for key in expected)
                or set(expected) - known_keys or "version" not in expected):
            fail(f"unexpected expected_keys in the preferences plan: {expected!r}")

        language = plan.get("language")
        if not isinstance(language, dict) or language.get("field") != "language":
            fail("the preferences plan must name language.field = 'language'")
        if language.get("selected_value") not in ("english", "chinese"):
            fail("language.selected_value must be 'english' or 'chinese'")
        if language.get("system_value") not in ("english", "chinese"):
            fail("language.system_value must be 'english' or 'chinese'")
        if language.get("selected_value") == language.get("system_value"):
            fail("the selected language must differ from the system language")
        for name in ("selected_markers", "system_markers", "row_labels"):
            markers = language.get(name)
            if not isinstance(markers, list) or not markers or not all(
                    isinstance(marker, str) and marker for marker in markers):
                fail(f"language.{name} must be a non-empty string list")
        if set(language["selected_markers"]) & set(language["system_markers"]):
            fail("the selected and system language markers must be disjoint exact text")
        segments = language.get("segment_labels")
        if not isinstance(segments, dict) or set(segments) != {"system", "english", "chinese"}:
            fail("language.segment_labels must name exactly system, english, and chinese")
        for name, labels in segments.items():
            if not isinstance(labels, list) or not labels or not all(
                    isinstance(label, str) and label for label in labels):
                fail(f"language.segment_labels.{name} must be a non-empty string list")

        remember = plan.get("remember_choice")
        if (not isinstance(remember, dict) or remember.get("field") != "remember_key"
                or remember.get("value") is not False):
            fail("remember_choice must turn off remember_key")
        for name in ("row_labels", "control_anchor_labels"):
            if name == "control_anchor_labels" and name not in remember:
                continue
            labels = remember.get(name)
            if not isinstance(labels, list) or not labels or not all(
                    isinstance(label, str) and label for label in labels):
                fail(f"remember_choice.{name} must be a non-empty string list")
        if remember.get("screen") not in ("settings", "key"):
            fail("remember_choice.screen must be 'settings' or 'key'")
        if remember.get("control_position") not in ("rightmost", "leftmost"):
            fail("remember_choice.control_position must be 'rightmost' or 'leftmost'")
        offsets = remember.get("control_offsets", [-24, -40, -8])
        if not isinstance(offsets, list) or not offsets or not all(
                isinstance(value, (int, float)) and abs(value) <= 120 for value in offsets):
            fail("remember_choice.control_offsets must be a non-empty list of small numbers")

        second = plan.get("second_change")
        if (not isinstance(second, dict) or second.get("field") != "language"
                or second.get("screen") != "settings" or second.get("value") not in ("english", "chinese")
                or second["value"] == language["selected_value"]):
            fail("second_change must select a distinct explicit language in Settings")
        labels = second.get("segment_labels")
        if not isinstance(labels, list) or not labels or not all(
                label in segments[second["value"]] for label in labels):
            fail("second_change.segment_labels must use the plan's exact language segment text")
        ui = plan.get("ui")
        if not isinstance(ui, dict):
            fail("the preferences plan has no ui object")
        for name in ("settings_nav_labels", "language_page_labels", "key_nav_labels"):
            labels = ui.get(name)
            if not isinstance(labels, list) or not labels or not all(
                    isinstance(label, str) and label for label in labels):
                fail(f"ui.{name} must be a non-empty string list")

    def log(self, message: str, **fields: object) -> None:
        suffix = " ".join(f"{key}={value}" for key, value in fields.items())
        line = f"{message}{(' ' + suffix) if suffix else ''}"
        self.lines.append(line)
        print(line, flush=True)

    def launch_env(self) -> dict[str, str]:
        return {
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin",
            "HOME": str(self.root / "home"),
            "CFFIXED_USER_HOME": str(self.root / "home"),
            "TMPDIR": str(self.root / "tmp") + "/",
            "TMP": str(self.root / "tmp"),
            "TEMP": str(self.root / "tmp"),
            "XDG_CONFIG_HOME": str(self.root / "app-state" / "config"),
            "XDG_CACHE_HOME": str(self.root / "app-state" / "cache"),
            "XDG_DATA_HOME": str(self.root / "app-state" / "data"),
            "XDG_STATE_HOME": str(self.root / "app-state" / "state"),
            "LANG": "en_US.UTF-8",
            "LC_ALL": "en_US.UTF-8",
            # Keep CFPreferences in-process so any AppKit window-state write
            # follows CFFIXED_USER_HOME instead of the shared cfprefsd's real
            # user home.
            "CFPREFERENCES_AVOID_DAEMON": "1",
            "USER": os.environ.get("USER", "admin"),
            "LOGNAME": os.environ.get("LOGNAME", "admin"),
            "SHELL": "/bin/zsh",
        }

    def swift_env(self) -> dict[str, str]:
        env = self.launch_env()
        env["CLANG_MODULE_CACHE_PATH"] = str(self.swift_cache)
        return env

    def native_env(self) -> dict[str, str]:
        """Environment for a real-account launch inside the disposable guest.

        The product resolves its data path from Darwin's account database, not
        HOME. This environment therefore uses the effective account's actual
        home and removes every redirect the isolated scenarios set, so a
        successful native-path run cannot be explained by environment-path
        substitution. It never points at the host or at a temporary home.
        """
        env = dict(os.environ)
        for name in ("CFFIXED_USER_HOME", "XDG_CONFIG_HOME", "XDG_CACHE_HOME",
                     "XDG_DATA_HOME", "XDG_STATE_HOME", "CFPREFERENCES_AVOID_DAEMON"):
            env.pop(name, None)
        env["HOME"] = str(self.native_home)
        env["PATH"] = "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin"
        env["USER"] = pwd.getpwuid(os.geteuid()).pw_name
        env["LOGNAME"] = env["USER"]
        env["SHELL"] = env.get("SHELL") or "/bin/zsh"
        return env

    def gui_env(self) -> dict[str, str]:
        env = self.native_env()
        env["CLANG_MODULE_CACHE_PATH"] = str(self.swift_cache)
        return env

    def swift_command(self, helper: Path) -> list[str]:
        """The historical interpreter command; hosted prebuilt mode overrides it."""
        return [str(XCRUN), "swift", str(helper)]

    def gui_swift(self, helper: Path, *arguments: str, timeout: int = 120) -> subprocess.CompletedProcess[str]:
        return result([*self.swift_command(helper), *arguments],
                      env=self.gui_env(), timeout=timeout)

    def assert_normal_quit(self, label: str, record: dict) -> None:
        if record.get("exit_status") != 0:
            fail(f"{label}: normal quit exited {record.get('exit_status')!r}, expected 0")

    @contextmanager
    def native_preferences_parent(self, label: str, *, allow_missing: bool = False):
        path = self.native_preferences
        if path != self.native_home.joinpath(*APPROVED_PREFERENCES_COMPONENTS):
            fail(f"{label}: not the approved native preferences path: {path}")
        if not self.account_volume or self.account_volume.get("apfs") is not True:
            fail(f"{label}: no local APFS Data volume proof")
        device = self.account_volume["st_dev"]
        flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        fd = os.open("/", flags)
        chain = []
        current = Path("/")
        alloto_root = path.parent.parent
        try:
            for name in path.parent.parts[1:]:
                current /= name
                try:
                    next_fd = os.open(name, flags, dir_fd=fd)
                except FileNotFoundError:
                    if allow_missing and self.native_home in current.parents:
                        yield None, chain
                        return
                    fail(f"{label}: native preferences ancestor is missing: {current}")
                except OSError as exc:
                    fail(f"{label}: cannot open real native preferences ancestor {current}: {exc}")
                os.close(fd)
                fd = next_fd
                info = os.fstat(fd)
                mode = stat.S_IMODE(info.st_mode)
                if current == self.native_home or self.native_home in current.parents:
                    if info.st_dev != device:
                        fail(f"{label}: {current} is not on the account's local APFS Data volume")
                if current in (alloto_root, path.parent) and (mode != 0o700 or info.st_uid != os.geteuid()):
                    fail(f"{label}: product directory must be account-owned with mode 0700: {current}")
                chain.append({"path": str(current), "mode": f"{mode:04o}",
                              "uid": info.st_uid, "device": info.st_dev})
            yield fd, chain
        finally:
            os.close(fd)

    def native_preferences_baseline(self) -> dict:
        """Prove the approved native path starts absent; never prefill it."""
        path = self.native_preferences
        with self.native_preferences_parent("initial baseline", allow_missing=True) as (_, ancestors):
            inventory = self.native_inventory()
            self.record("isolation", "native_preferences_before", inventory)
            if inventory["exists"]:
                fail(f"the disposable guest account already has Alloto state: {inventory['root']}")
        record = {
            "path": str(path),
            "path_from_account_home": APPROVED_PREFERENCES_COMPONENTS,
            "account_home": str(self.native_home),
            "account_home_source": "getpwuid_r(geteuid()) in the disposable Tart guest",
            "absent_before_first_launch": True,
            "existing_ancestors": ancestors,
            "host_home_used": False,
        }
        self.log("proved the approved native preferences path is absent at baseline",
                 path=path)
        return record

    def parse_native_preferences(self, label: str) -> dict:
        with self.native_preferences_parent(label) as (parent_fd, chain):
            return self.read_native_preferences(label, parent_fd, chain)

    def read_native_preferences(self, label: str, parent_fd: int, chain: list[dict], *,
                                allow_missing: bool = False) -> dict | None:
        path = self.native_preferences
        account_device = self.account_volume["st_dev"]
        try:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        except FileNotFoundError:
            if allow_missing:
                return None
            fail(f"{label}: the native preferences record is missing: {path}")
        except OSError as exc:
            fail(f"{label}: cannot open the native preferences record {path}: {exc}")
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_dev != account_device
                    or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
                fail(f"{label}: expected a regular, unlinked-to-other-paths 0600 account file "
                     f"on the APFS Data volume: {path}")
            if not 0 < info.st_size <= PREFERENCES_LIMIT:
                fail(f"{label}: the native preferences record has implausible size {info.st_size}")
            payload = stream.read(PREFERENCES_LIMIT + 1)
            if len(payload) != info.st_size:
                fail(f"{label}: the native preferences record changed size during read")
        text = payload.decode("utf-8")
        values: dict[str, object] = {}
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            key, separator, value = line.partition("=")
            if not separator:
                fail(f"{label}: native preferences line {number} has no '='")
            key = key.strip()
            value = value.strip()
            if key in values:
                fail(f"{label}: duplicate native preferences key {key!r}")
            if key == "version":
                if not value.isdigit():
                    fail(f"{label}: version is not a positive integer")
                values[key] = int(value)
            elif key == "language":
                if value not in ("system", "english", "chinese"):
                    fail(f"{label}: unexpected language value {value!r}")
                values[key] = value
            elif key in ("sync_new_models", "auto_update", "remember_key"):
                if value not in ("true", "false"):
                    fail(f"{label}: {key} is not a boolean: {value!r}")
                values[key] = value == "true"
            elif key in ("selected_model", "target_scope"):
                values[key] = value
            else:
                fail(f"{label}: unexpected native preferences key {key!r}")
            if key not in self.preferences_plan["expected_keys"]:
                fail(f"{label}: key {key!r} is not in the plan's expected_keys")
        if values.get("version") != 1:
            fail(f"{label}: native preferences version is {values.get('version')!r}, expected 1")
        for key in self.preferences_plan["expected_keys"]:
            if key not in values:
                fail(f"{label}: native preferences record is missing expected key {key!r}")
        record = {
            "path": str(path),
            "account_home": str(self.native_home),
            "values": values,
            "raw": text,
            "sha256": sha256_file_bytes(payload),
            "bytes": info.st_size,
            "mode": f"{stat.S_IMODE(info.st_mode):04o}",
            "uid": info.st_uid,
            "device": info.st_dev,
            "account_home_device": account_device,
            "same_volume_as_account_home": True,
            "volume": self.account_volume,
            "ancestors": chain,
        }
        self.log("read the actual native preferences file", label=label,
                 sha256=record["sha256"], values=values)
        return record

    def assert_native_values(self, label: str, snapshot: dict, expected: dict[str, object]) -> None:
        for key, value in expected.items():
            observed = snapshot["values"].get(key)
            if observed != value:
                fail(f"{label}: native preference {key}={observed!r}, expected {value!r}")

    def native_inventory(self) -> dict:
        """Inventory the full native Alloto tree, enforcing only the allowed paths.

        This is the before/after real-home check for the native scenario: every entry
        below ``~/Library/Application Support/Alloto`` is listed without a
        depth cut or prefix cap, and anything outside the approved persistence
        paths fails the trial instead of being pruned from the evidence.
        """
        root = self.native_home / "Library" / "Application Support" / "Alloto"
        return native_alloto_inventory(
            root, allowed=EXPECTED_NATIVE_ALLOTO_ENTRIES,
            limit=NATIVE_APP_SUPPORT_LIMIT,
        )

    def prove_account_data_volume(self) -> dict:
        """Prove the disposable account's home is on the APFS Data volume.

        ``diskutil info /`` describes the sealed read-only snapshot, so probing
        it cannot validate the volume where the product writes preferences.
        ``df`` resolves the real mount behind the firmlink and ``diskutil``
        confirms the same device and APFS container.
        """
        if DATA_VOLUME.is_symlink() or not DATA_VOLUME.is_dir():
            fail(f"the APFS Data volume is not mounted at {DATA_VOLUME}")
        df_output = must([str(DF), "-P", str(self.native_home)], timeout=30).stdout
        data_bytes = must([str(DISKUTIL), "info", "-plist", str(DATA_VOLUME)],
                          timeout=30).stdout.encode()
        root_bytes = must([str(DISKUTIL), "info", "-plist", "/"], timeout=30).stdout.encode()
        record = account_data_volume_record(self.native_home, df_output, data_bytes, root_bytes)
        record["st_dev"] = DATA_VOLUME.stat().st_dev
        return record

    def verify_native_mount(self, path: Path, label: str) -> None:
        device, mount = parse_df_mount(must([str(DF), "-P", str(path)], timeout=30).stdout, path)
        if (device, str(mount)) != (self.account_volume["device"], self.account_volume["mount_point"]):
            fail(f"{label}: {path} is not on the proven local APFS Data mount")

    def native_quit(self, pid: int, label: str, timeout: int = 15) -> dict:
        """Ask the app to quit normally and prove the process/window are gone."""
        completed = self.gui_swift(self.input_helper, "terminate", str(pid), timeout=60)
        method = "ns_running_application_terminate"
        if completed.returncode != 0:
            completed = self.gui_swift(self.input_helper, "cmd-q", timeout=60)
            method = "cg_event_cmd_q"
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.processes.get(pid) is not None and self.processes[pid].poll() is not None:
                break
            if not process_alive(pid):
                break
            time.sleep(0.2)
        if process_alive(pid):
            fail(f"{label}: the app did not quit after a normal terminate request")
        process = self.processes.get(pid)
        exit_status = process.returncode if process is not None else None
        absent = self.proven_absent_window(pid, f"{label} quit")
        record = {
            "method": method,
            "exit_status": exit_status,
            "still_alive": False,
            "window_after_quit": "absent",
            "window_lookup_after_quit": absent["lookup"],
            "window_lookup_exit_code": absent["exit_code"],
        }
        self.log("quit the app normally and proved the window is gone", label=label,
                 method=method, exit_status=exit_status)
        return record

    def prepare_gui_environment(self) -> dict:
        """Hide the disposable guest Dock so the native window can reach its rows.

        The window server clamps a non-fullscreen window to ``visibleFrame``.
        With a visible Dock that is 1440x790, which still clips the About
        version. This writes only the disposable guest account's Dock autohide
        preference and restarts Dock; no product path, TCC setting, or host file
        is touched.
        """
        if self.gui_environment is not None:
            return self.gui_environment
        completed = must([str(DEFAULTS), "write", "com.apple.dock", "autohide",
                          "-bool", "true"], timeout=30)
        must([str(KILLALL), "Dock"], timeout=30)
        deadline = time.monotonic() + 10
        observed = ""
        while time.monotonic() < deadline:
            time.sleep(0.25)
            read = result([str(DEFAULTS), "read", "com.apple.dock", "autohide"], timeout=20)
            observed = read.stdout.strip() or read.stderr.strip()
            if read.returncode == 0 and observed == "1":
                break
        if observed != "1":
            fail(f"could not hide the disposable guest Dock: {observed!r}")
        self.gui_environment = {
            "dock_autohide": True,
            "defaults_written": "com.apple.dock autohide -bool true",
            "dock_restarted": True,
            "scope": "disposable Tart guest account UI only; the product never reads this value",
            "reason": "a visible Dock limits the ordinary window to 790 pt and clips the About version",
        }
        self.log("prepared the disposable guest GUI environment", dock_autohide=True)
        return self.gui_environment

    def gui_input_trust(self) -> dict:
        completed = self.gui_swift(self.ax_helper, "trusted", timeout=90)
        observed = completed.stdout.strip()
        if completed.returncode != 0 or observed != "trusted=true":
            fail(f"Accessibility trust is required for synthetic GUI input, observed "
                 f"exit {completed.returncode} {observed!r} {completed.stderr.strip()[-300:]!r}")
        return {"observed": observed, "source": "AXIsProcessTrusted() in the disposable Tart guest"}

    def gui_bounds(self, pid: int) -> tuple[dict | None, str]:
        completed = self.gui_swift(self.bounds_helper, str(pid), timeout=60)
        if completed.returncode != 0:
            return None, (completed.stderr.strip() or f"exit {completed.returncode}")[-400:]
        try:
            value = json.loads(completed.stdout.strip())
        except json.JSONDecodeError:
            return None, f"unexpected bounds output: {completed.stdout.strip()!r}"
        required = {"number", "pid", "x", "y", "width", "height"}
        if not required.issubset(value) or value["pid"] != pid or value["width"] <= 0 or value["height"] <= 0:
            return None, f"incomplete bounds output: {value!r}"
        return value, ""

    def gui_screenshot(self, pid: int, label: str) -> dict:
        bounds, reason = self.gui_bounds(pid)
        if bounds is None:
            fail(f"{label}: no provable window for pid {pid}: {reason}")
        (self.root / "shots").mkdir(mode=0o700, exist_ok=True)
        destination = self.root / "shots" / f"{label}.png"
        exported = self.shots_dir / destination.name
        if any(path.exists() or path.is_symlink() for path in (destination, exported)):
            fail(f"{label}: screenshot label already used")
        completed = result([str(SCREENCAPTURE), "-x", "-o", "-l", str(bounds["number"]),
                            str(destination)], timeout=30)
        if completed.returncode != 0 or not destination.is_file() or destination.stat().st_size == 0:
            fail(f"{label}: window-only screenshot failed: {completed.stderr.strip()[-300:]}")
        dimensions = result([str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(destination)],
                            timeout=20)
        width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
        height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
        if not width or not height or int(width.group(1)) <= 0 or int(height.group(1)) <= 0:
            fail(f"{label}: screenshot has no readable dimensions")
        shutil.copyfile(destination, exported)
        record = {
            "file": f"screenshots/{destination.name}",
            "sha256": sha256_file(destination),
            "bytes": destination.stat().st_size,
            "width": int(width.group(1)),
            "height": int(height.group(1)),
            "window_number": bounds["number"],
            "window_bounds": bounds,
        }
        self.log("captured a window-only GUI screenshot", label=label,
                 sha256=record["sha256"], dimensions=f"{record['width']}x{record['height']}")
        return record

    def export_ocr_input(self, source: Path) -> dict:
        exported = self.shots_dir / source.name
        if not exported.exists():
            shutil.copyfile(source, exported)
        return {"file": f"screenshots/{source.name}", "sha256": sha256_file(source)}

    def gui_ocr_image(self, label: str, source: Path, *,
                      witness: dict | None = None) -> tuple[list[dict], dict]:
        if witness is None:
            witness = {}
        if "input" not in witness:
            witness["input"] = self.export_ocr_input(source)
        completed = self.gui_swift(self.ocr_helper, str(source), "zh-Hans", "en-US", timeout=180)
        output = self.shots_dir / f"{label}.ocr.json"
        with output.open("xb") as stream:
            payload = completed.stdout.encode("utf-8")
            stream.write(payload)
        witness["output"] = {"file": f"screenshots/{output.name}",
                             "sha256": sha256_file_bytes(payload)}
        if completed.returncode != 0:
            fail(f"{label}: OCR failed: {completed.stderr.strip()[-400:]}")
        try:
            entries = json.loads(completed.stdout)
        except json.JSONDecodeError:
            fail(f"{label}: OCR returned non-JSON: {completed.stdout.strip()[:400]!r}")
        if not isinstance(entries, list):
            fail(f"{label}: OCR returned a non-list")
        self.log(f"OCR {label}: " + " | ".join(entry.get("text", "") for entry in entries)[:1200])
        return entries, witness

    def gui_ocr(self, label: str, screenshot: dict) -> tuple[list[dict], dict]:
        source = self.root / "shots" / Path(screenshot["file"]).name
        upscaled = source.with_name(f"{label}-upscaled.png")
        shutil.copyfile(source, upscaled)
        factor = 3
        completed = result([str(SIPS), "-z", str(screenshot["height"] * factor),
                            str(screenshot["width"] * factor), str(upscaled)], timeout=30)
        if completed.returncode != 0:
            fail(f"{label}: could not upscale the screenshot for OCR")
        return self.gui_ocr_image(label, upscaled)

    def gui_ocr_crop(self, label: str, screenshot: dict, region: dict[str, int],
                     scale: int, *, witness: dict | None = None) -> tuple[list[dict], dict]:
        """OCR one high-resolution crop and translate pixels back to the source."""
        if witness is None:
            witness = {}
        witness["crop"] = {
            "source": screenshot["file"],
            "source_sha256": screenshot["sha256"],
            "region": region,
            "scale": scale,
            "exact_only": True,
        }
        source = self.root / "shots" / Path(screenshot["file"]).name
        cropped = source.with_name(f"{label}-crop.png")
        if cropped.exists() or cropped.is_symlink():
            fail(f"{label}: crop already exists")
        try:
            completed = self.gui_swift(
                self.crop_helper, str(source), str(cropped),
                str(region["x"]), str(region["y"]), str(region["width"]),
                str(region["height"]), str(scale), timeout=60,
            )
        finally:
            if cropped.is_file() and not cropped.is_symlink():
                witness["input"] = self.export_ocr_input(cropped)
        if completed.returncode != 0 or "input" not in witness or cropped.stat().st_size == 0:
            fail(f"{label}: high-resolution crop failed: "
                 f"{completed.stderr.strip()[-400:]}")
        entries, witness = self.gui_ocr_image(label, cropped, witness=witness)
        return crop_entries_to_source(entries, region, scale), witness

    def gui_title_retry(self, page: dict, labels: list[str], label: str) -> tuple[dict | None, dict]:
        screenshot = page["screenshot"]
        region = title_crop_region(screenshot["width"], screenshot["height"])
        witness = {"label": label, "requested": labels}
        self.title_crops.append(witness)
        try:
            entries, _ = self.gui_ocr_crop(label, screenshot, region, TITLE_CROP_SCALE,
                                          witness=witness)
        except Exception as exc:
            witness["error"] = str(exc)
            raise
        match = find_exact_text(entries, labels)
        witness["matched_text"] = None if match is None else match.get("text")
        witness["observed"] = [entry.get("text", "") for entry in entries]
        witness["entries"] = entries
        self.log("retried an exact title label on a high-resolution crop",
                 label=label, matched=witness["matched_text"],
                 observed=witness["observed"][:20])
        return match, witness

    def gui_row_retry(self, page: dict, labels: list[str], label: str,
                      candidate: dict) -> tuple[dict | None, dict]:
        region = row_crop_region(candidate, page["screenshot"]["width"],
                                 page["screenshot"]["height"])
        entries, witness = self.gui_ocr_crop(label, page["screenshot"], region, ROW_CROP_SCALE)
        match = find_exact_text(entries, labels)
        witness["requested"] = labels
        witness["candidate_text"] = candidate.get("text")
        witness["matched_text"] = None if match is None else match.get("text")
        witness["observed"] = [entry.get("text", "") for entry in entries]
        witness["entries"] = entries
        self.log("retried an exact row label on a high-resolution crop",
                 label=label, matched=witness["matched_text"],
                 observed=witness["observed"][:10])
        return match, witness

    def gui_row_anchor(self, page: dict, labels: list[str], label: str) -> dict | None:
        """Find a row label, with one exact high-resolution crop retry."""
        anchor = self.gui_find(page["entries"], labels)
        if anchor is not None:
            return anchor
        candidate = self.gui_find_loose(page["entries"], labels)
        if candidate is None:
            return None
        anchor, retry = self.gui_row_retry(page, labels, label, candidate)
        page["row_retry"] = retry
        if anchor is not None:
            page["entries"] = [*retry.get("entries", []), *page["entries"]]
        return anchor

    def gui_prepare_window(self, pid: int) -> dict:
        """Resize once to the visible screen frame and prove it did not shrink."""
        if pid in self.prepared_windows:
            return self.prepared_windows[pid]
        before, reason = self.gui_bounds(pid)
        if before is None:
            fail(f"prepare window: no provable window for pid {pid}: {reason}")
        completed = self.gui_swift(self.resize_helper, str(pid), timeout=60)
        if completed.returncode != 0:
            fail(f"prepare window: native resize failed for pid {pid}: "
                 f"{completed.stdout.strip()[-300:]} {completed.stderr.strip()[-300:]}")
        after = None
        for _ in range(10):
            time.sleep(0.2)
            after, _ = self.gui_bounds(pid)
            if (after is not None and after["width"] >= before["width"]
                    and after["height"] >= before["height"]):
                break
        if (after is None or after["width"] < before["width"]
                or after["height"] < before["height"]):
            fail(f"prepare window: resize shrank or lost the PID-owned window "
                 f"{before} -> {after}")
        record = {"before": before, "after": after,
                  "enlarged": (after["width"] > before["width"]
                               or after["height"] > before["height"]),
                  "source": "macos-window-resize.swift screen frame below the menu bar"}
        self.prepared_windows[pid] = record
        self.log("prepared the native GUI window geometry", pid=pid,
                 before=f"{before['width']}x{before['height']}",
                 after=f"{after['width']}x{after['height']}")
        return record

    @staticmethod
    def gui_find(entries: list[dict], labels: list[str]) -> dict | None:
        """Return only a whole-label exact match (see :func:`normalize_label`).

        A substring match is never evidence: for example ``Language`` must not
        select ``Language and region``. Candidates that are only useful to
        center a crop go through :meth:`gui_find_loose` instead.
        """
        lowered = [normalize_label(label) for label in labels]
        for label in lowered:
            for entry in entries:
                if normalize_label(entry.get("text", "")) == label:
                    return entry
        return None

    @staticmethod
    def gui_nav_target(entries: list[dict], labels: list[str]) -> dict | None:
        """Pick the lowest exact sidebar/title match, never a substring.

        The same label can appear as a window title at the top and as a sidebar
        row; the lower entry is the navigable one.
        """
        wanted = {normalize_label(label) for label in labels}
        exact = [entry for entry in entries
                 if normalize_label(entry.get("text", "")) in wanted]
        return max(exact, key=lambda entry: entry["y"]) if exact else None

    @staticmethod
    def gui_find_loose(entries: list[dict], labels: list[str]) -> dict | None:
        """Find a row candidate for crop centering only; never final evidence.

        This deliberately ignores the leading icon glyph and internal spaces so
        a high-resolution crop can be centered on the row. The crop must then
        return a whole-label exact match before the row is used.
        """
        def compact(text: str) -> str:
            return "".join(text.split()).casefold()

        for label in labels:
            wanted = compact(label)
            if not wanted:
                continue
            for entry in entries:
                if wanted in compact(entry.get("text", "")):
                    return entry
        return None

    @staticmethod
    def gui_row_entries(entries: list[dict], anchor: dict) -> list[dict]:
        row = [entry for entry in entries
               if abs(entry["y"] - anchor["y"]) <= 10 and abs(entry["x"] - anchor["x"]) > 0.5]
        row.sort(key=lambda entry: entry["x"] + entry["width"])
        return row

    def gui_click(self, entry: dict, bounds: dict, screenshot: dict, label: str,
                  *, offset: float = 0.0) -> dict:
        scale_x = bounds["width"] / screenshot["width"]
        scale_y = bounds["height"] / screenshot["height"]
        x = bounds["x"] + (entry["x"] + entry["width"] / 2 + offset) * scale_x
        y = bounds["y"] + (entry["y"] + entry["height"] / 2) * scale_y
        completed = self.gui_swift(self.input_helper, "click", f"{x:.1f}", f"{y:.1f}", timeout=60)
        attempt = {
            "label": label,
            "text": entry.get("text"),
            "screen": [round(x, 1), round(y, 1)],
            "exit": completed.returncode,
            "stdout": completed.stdout.strip()[-300:],
            "stderr": completed.stderr.strip()[-300:],
        }
        if completed.returncode != 0:
            fail(f"{label}: synthetic click failed: {attempt}")
        self.log("posted a GUI click", label=label, text=entry.get("text"),
                 screen=attempt["screen"])
        return attempt

    def gui_row_control_points(self, page: dict, change: dict, anchor: dict) -> list[dict]:
        """Return candidate click points for one settings row control.

        OCR cannot see a switch that has no text, so the plan names an optional
        anchor (a neighbouring link) and offsets. Without an anchor, the
        rightmost text on the row is used, and then the right edge of the
        content area. Each candidate is tried until the preference file proves
        the intended field changed.
        """
        bounds = page["bounds"]
        screenshot = page["screenshot"]
        scale_x = bounds["width"] / screenshot["width"]
        scale_y = bounds["height"] / screenshot["height"]
        y = bounds["y"] + (anchor["y"] + anchor["height"] / 2) * scale_y
        points: list[dict] = []

        def add(screen_x: float, source: str) -> None:
            points.append({"x": round(screen_x, 1), "y": round(y, 1), "source": source})

        anchor_labels = change.get("control_anchor_labels")
        if anchor_labels:
            anchor_entry = self.gui_find(page["entries"], anchor_labels)
            if anchor_entry is not None:
                right = bounds["x"] + (anchor_entry["x"] + anchor_entry["width"]) * scale_x
                for offset in change.get("control_offsets", [-24, -40, -8]):
                    add(right + offset, f"anchor:{anchor_entry['text']} offset:{offset}")
        row = self.gui_row_entries(page["entries"], anchor)
        if len(row) > 1:
            entry = row[-1] if change["control_position"] == "rightmost" else row[0]
            add(bounds["x"] + (entry["x"] + entry["width"] / 2) * scale_x,
                f"row-text:{entry.get('text')}")
        for offset in (150, 130, 110):
            add(bounds["x"] + bounds["width"] - offset, f"window-right offset:{offset}")
        unique: list[dict] = []
        seen: set[tuple[float, float]] = set()
        for point in points:
            key = (point["x"], point["y"])
            if key not in seen:
                seen.add(key)
                unique.append(point)
        return unique

    def gui_change_row(self, pid: int, change_name: str) -> dict:
        change = self.preferences_plan[change_name]
        page = self.gui_page(pid, change["screen"], change_name)
        anchor = self.gui_row_anchor(page, change["row_labels"], f"{change_name}-row-page")
        for attempt in range(3):
            if anchor is not None:
                break
            self.gui_scroll(pid, -15)
            page = self.gui_capture(pid, f"{change_name}-scroll-{attempt}")
            page["screen"] = change["screen"]
            anchor = self.gui_row_anchor(page, change["row_labels"],
                                         f"{change_name}-row-scroll-{attempt}")
        if anchor is None:
            fail(f"{change_name}: no OCR row label in {change['row_labels']!r} on the "
                 f"{change['screen']} screen; observed "
                 f"{[entry['text'] for entry in page['entries']][:80]}")
        before = self.parse_native_preferences(f"{change_name}-before")
        before_page = self.phase_capture(pid, f"{change_name}-phase-before")
        anchor = self.gui_row_anchor(before_page, change["row_labels"],
                                     f"{change_name}-row-before")
        if anchor is None:
            fail(f"{change_name}: the setting row is absent from the pre-click screenshot")
        attempts = []
        after = before
        for point in self.gui_row_control_points(before_page, change, anchor):
            completed = self.gui_swift(self.input_helper, "click",
                                       f"{point['x']:.1f}", f"{point['y']:.1f}", timeout=60)
            attempt = {"point": point, "exit": completed.returncode,
                       "stdout": completed.stdout.strip()[-200:],
                       "stderr": completed.stderr.strip()[-200:]}
            attempts.append(attempt)
            self.log(f"clicked a candidate control for {change_name}",
                     point=point, exit=completed.returncode)
            if completed.returncode != 0:
                continue
            time.sleep(1.2)
            after = self.parse_native_preferences(f"{change_name}-after")
            if after["values"].get(change["field"]) == change["value"]:
                break
        expected = {change["field"]: change["value"]}
        self.assert_native_values(f"{change_name}-after", after, expected)
        self.assert_only_changed(change_name, before, after, expected)
        transition = preference_transition(before, after, change["field"], change["value"])
        after_page = self.phase_capture(pid, f"{change_name}-phase-after")
        before_shot, after_shot = before_page["screenshot"], after_page["screenshot"]
        if before_shot["sha256"] == after_shot["sha256"]:
            fail(f"{change_name}: the before/after phase screenshots are identical")
        record = {"screen": change["screen"], "row_label": anchor, "attempts": attempts,
                  "row_retry": before_page.get("row_retry"),
                  "before": before, "after": after, "transition": transition,
                  "phase_screenshots": {
                      "before": before_shot["file"], "after": after_shot["file"],
                      "before_sha256": before_shot["sha256"],
                      "after_sha256": after_shot["sha256"],
                      "before_ocr": before_page["ocr"], "after_ocr": after_page["ocr"]}}
        self.log(f"changed {change['field']} through the GUI", value=change["value"])
        return record

    def phase_capture(self, pid: int, label: str) -> dict:
        page = self.gui_capture(pid, label)
        self.phase_screenshots[label] = {**page["screenshot"], "ocr": page["ocr"]}
        return page

    def assert_only_changed(self, label: str, before: dict, after: dict,
                            expected: dict[str, object]) -> None:
        keys = set(before["values"]) | set(after["values"])
        for key in sorted(keys):
            if key in expected:
                continue
            if before["values"].get(key) != after["values"].get(key):
                fail(f"{label}: unrelated native preference {key} changed from "
                     f"{before['values'].get(key)!r} to {after['values'].get(key)!r}")

    @staticmethod
    def gui_downscale_entries(entries: list[dict], factor: int = 3) -> list[dict]:
        scaled: list[dict] = []
        for entry in entries:
            copy = dict(entry)
            for key in ("x", "y", "width", "height"):
                if isinstance(copy.get(key), (int, float)):
                    copy[key] = round(copy[key] / factor, 1)
            scaled.append(copy)
        return scaled

    def gui_scroll(self, pid: int, lines: int) -> dict:
        bounds, reason = self.gui_bounds(pid)
        if bounds is None:
            fail(f"scroll: no provable window for pid {pid}: {reason}")
        activated = self.gui_swift(self.input_helper, "activate", str(pid), timeout=60)
        if activated.returncode != 0:
            fail(f"scroll activation failed: {activated.stderr.strip()[-300:]}")
        time.sleep(0.25)
        # A synthetic mouse move alone does not reliably make the target the key
        # window or establish GPUI's scroll hitbox in this guest. Click an empty
        # right-margin point (outside the centered content column) first.
        focus_x = bounds["x"] + bounds["width"] - 24
        focus_y = bounds["y"] + 64
        focused = self.gui_swift(self.input_helper, "click",
                                 f"{focus_x:.1f}", f"{focus_y:.1f}", timeout=60)
        if focused.returncode != 0:
            fail(f"scroll focus click failed: {focused.stderr.strip()[-300:]}")
        time.sleep(0.25)
        x = bounds["x"] + bounds["width"] / 2
        y = bounds["y"] + bounds["height"] / 2
        completed = self.gui_swift(self.input_helper, "scroll",
                                   f"{x:.1f}", f"{y:.1f}", str(lines), timeout=60)
        if completed.returncode != 0:
            fail(f"scroll failed: {completed.stderr.strip()[-300:]}")
        time.sleep(0.4)
        return {"lines": lines, "point": [round(x, 1), round(y, 1)],
                "focus_point": [round(focus_x, 1), round(focus_y, 1)]}

    def gui_capture(self, pid: int, label: str) -> dict:
        screenshot = self.gui_screenshot(pid, label)
        entries, ocr = self.gui_ocr(label, screenshot)
        return {"bounds": screenshot["window_bounds"], "screenshot": screenshot,
                "entries": self.gui_downscale_entries(entries), "ocr": ocr}

    @staticmethod
    def gui_witness(page: dict) -> dict:
        return {"screenshot": page["screenshot"]["file"],
                "screenshot_sha256": page["screenshot"]["sha256"], "ocr": page["ocr"]}

    def gui_navigate(self, pid: int, labels: list[str], label: str,
                     page_markers: list[str] | None = None) -> dict:
        self.gui_prepare_window(pid)
        self.gui_scroll(pid, 30)
        nav = self.gui_capture(pid, f"{label}-nav")
        entries = nav["entries"]
        target = None
        try:
            target, retry = self.gui_title_retry(nav, labels, f"{label}-nav-title")
            nav["title_retry"] = retry
        except TrialError as exc:
            nav["title_retry"] = {"error": str(exc)}
        if target is None:
            target = self.gui_nav_target(entries, labels)
        if target is None:
            fail(f"{label}: nav label not found in {labels!r}; "
                 f"observed {[entry['text'] for entry in entries][:60]}")
        self.gui_click(target, nav["bounds"], nav["screenshot"], f"{label}-nav")
        time.sleep(1.2)
        self.gui_scroll(pid, 30)
        page = self.gui_capture(pid, f"{label}-page")
        if page_markers:
            marker = self.gui_find(page["entries"], page_markers)
            if marker is None:
                marker, retry = self.gui_title_retry(page, page_markers, f"{label}-page-title")
                page["title_retry"] = retry
                if marker is not None:
                    page["entries"] = [*retry.get("entries", []), *page["entries"]]
            if marker is None:
                fail(f"{label}: page marker not found in {page_markers!r}; "
                     f"observed {[entry['text'] for entry in page['entries']][:60]}")
        page["window_geometry"] = self.prepared_windows[pid]
        return page

    def gui_page(self, pid: int, screen_name: str, label: str) -> dict:
        plan = self.preferences_plan
        if screen_name == "settings":
            return self.gui_navigate(pid, plan["ui"]["settings_nav_labels"], label,
                                     plan["ui"]["language_page_labels"])
        return self.gui_navigate(pid, plan["ui"]["key_nav_labels"], label)

    def gui_open_settings(self, pid: int, label: str) -> dict:
        return self.gui_page(pid, "settings", label)

    def language_markers(self, value: str) -> list[str]:
        language = self.preferences_plan["language"]
        if value == language["selected_value"]:
            return language["selected_markers"]
        if value == language["system_value"]:
            return language["system_markers"]
        if value == "chinese":
            return language["selected_markers"]
        if value in ("english", "system"):
            return language["system_markers"]
        fail(f"no language markers are defined for {value!r}")

    def gui_verify_language(self, pid: int, expected: str, label: str) -> dict:
        return self.verify_language_witness(self.gui_open_settings(pid, label), expected)

    def verify_language_witness(self, page: dict, expected: str) -> dict:
        """Require the exact rendered text for the expected UI language.

        A glyph-range check is not evidence: it accepts any Chinese character,
        including unrelated labels. The plan's markers must match exactly, and
        the other language's markers must be absent.
        """
        markers = self.language_markers(expected)
        language = self.preferences_plan["language"]
        other = (language["system_markers"] if expected == language["selected_value"]
                 else language["selected_markers"])
        entries = page["entries"]
        missing = missing_exact_markers(entries, markers)
        title_retry = None
        if missing:
            label = Path(page["screenshot"]["file"]).stem
            try:
                _, title_retry = self.gui_title_retry(page, markers, f"{label}-title")
                entries = [*title_retry.get("entries", []), *entries]
                missing = missing_exact_markers(entries, markers)
            except TrialError as exc:
                title_retry = {"error": str(exc)}
        other_entry = find_exact_text(entries, other)
        record = {
            "screen": "settings",
            "expected_language": expected,
            "expected_markers": markers,
            "missing_markers": missing,
            "other_language_marker_present": other_entry.get("text") if other_entry else None,
            "title_retry": title_retry,
            "texts": [entry["text"] for entry in entries],
            **self.gui_witness(page),
        }
        if missing:
            fail(f"the {expected} language text is not visible exactly in the settings "
                 f"screen; missing {missing!r}; observed {record['texts'][:60]}")
        if other_entry is not None:
            fail(f"the {expected} language screen still shows the other language marker "
                 f"{other_entry.get('text')!r}")
        self.log("verified the exact UI language text", language=expected,
                 markers=markers)
        return record

    def gui_verify_about_version(self, pid: int, expected_version: str, label: str) -> dict:
        page = self.gui_open_settings(pid, label)
        entries: list[dict] = []
        match = None
        for attempt in range(6):
            if attempt:
                self.gui_scroll(pid, -10)
                page = self.gui_capture(pid, f"{label}-scroll-{attempt}")
            entries = page["entries"]
            joined = " | ".join(entry.get("text", "") for entry in entries)
            match = re.search(r"(?:Version|版本)\s*(\d+\.\d+\.\d+)", joined, re.IGNORECASE)
            if match is not None:
                break
        if match is None:
            joined = " | ".join(entry.get("text", "") for entry in entries)
            fail(f"the About row version is not visible; observed {joined[:1500]}")
        if match.group(1) != expected_version:
            fail(f"the About row shows {match.group(1)!r}, expected {expected_version!r}")
        record = {
            "expected_version": expected_version,
            "observed_version": match.group(1),
            "source": "Settings About row rendered from the cargo package version",
            "texts": [entry["text"] for entry in entries],
            **self.gui_witness(page),
        }
        self.log("verified the About row version", version=record["observed_version"])
        return record

    def gui_select_language(self, pid: int, target: str, label: str,
                            segment_labels: list[str] | None = None) -> dict:
        """Click one explicit language segment and prove the persisted transition.

        The target is matched by its exact segment text (for example ``English``
        or ``中文``), not by position or by the glyph range of the page.
        """
        language = self.preferences_plan["language"]
        if target not in ("english", "chinese"):
            fail(f"refusing a non-explicit language target: {target!r}")
        wanted = segment_labels or language["segment_labels"][target]
        self.gui_open_settings(pid, label)
        before_page = self.phase_capture(pid, f"{label}-phase-before")
        segment = find_exact_text(before_page["entries"], wanted)
        if segment is None:
            fail(f"{label}: no exact {target} segment in {wanted!r}; observed "
                 f"{[entry['text'] for entry in before_page['entries']][:60]}")
        exists = self.native_preferences.exists() or self.native_preferences.is_symlink()
        before = self.parse_native_preferences(f"{label}-before") if exists else None
        clicked = self.gui_click(segment, before_page["bounds"], before_page["screenshot"], label)
        time.sleep(1.2)
        after_page = self.phase_capture(pid, f"{label}-phase-after")
        before_shot, after_shot = before_page["screenshot"], after_page["screenshot"]
        if before_shot["sha256"] == after_shot["sha256"]:
            fail(f"{label}: the before/after phase screenshots are identical")
        verified = self.verify_language_witness(after_page, target)
        after = self.parse_native_preferences(f"{label}-after")
        self.assert_native_values(f"{label}-after", after, {language["field"]: target})
        if before is not None:
            self.assert_only_changed(label, before, after, {language["field"]: target})
        transition = preference_transition(before, after, language["field"], target)
        record = {"screen": "settings", "segment": segment, "clicked": clicked,
                  "ui": verified, "before": before, "after": after,
                  "transition": transition,
                  "phase_screenshots": {
                      "before": before_shot["file"], "after": after_shot["file"],
                      "before_sha256": before_shot["sha256"],
                      "after_sha256": after_shot["sha256"],
                      "before_ocr": before_page["ocr"], "after_ocr": after_page["ocr"]}}
        self.log("selected an explicit language through the GUI", target=target,
                 stored=after["values"].get(language["field"]))
        return record

    def record(self, section: str, key: str, value: object) -> None:
        self.evidence[section][key] = value

    def expected_executable_architectures(self) -> list[str]:
        """Mach-O slices a verified bundle must contain.

        The disposable Tart path is a native arm64 guest, so its default stays
        exactly ``["arm64"]``. The GitHub-hosted adapter overrides this with the
        single native slice of its runner (arm64 or x86_64); a bundle with any
        other slice set is refused.
        """
        return ["arm64"]

    def inspect_app(self, app: Path, expected_sha: str, expected_version: str,
                    label: str, *, check_minimum: bool = True) -> dict:
        app = app.resolve()
        if app.is_symlink() or not app.is_dir():
            fail(f"{label}: app bundle is missing or a symlink: {app}")
        executable = regular_file(app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        info = read_plist(regular_file(app / "Contents" / "Info.plist", f"{label} Info.plist"))
        digest = sha256_file(executable)
        if digest != expected_sha:
            fail(f"{label}: executable sha256 {digest} != expected {expected_sha}")
        short = info.get("CFBundleShortVersionString")
        if short != expected_version:
            fail(f"{label}: CFBundleShortVersionString {short!r} != {expected_version!r}")
        if info.get("CFBundleIdentifier") != "ai.alloto.desktop":
            fail(f"{label}: unexpected CFBundleIdentifier {info.get('CFBundleIdentifier')!r}")
        if info.get("LSMinimumSystemVersion") != "12.0":
            fail(f"{label}: LSMinimumSystemVersion is {info.get('LSMinimumSystemVersion')!r}")
        expected_architectures = self.expected_executable_architectures()
        architectures = must([str(XCRUN), "lipo", "-archs", str(executable)],
                             env=self.launch_env()).stdout.split()
        if architectures != expected_architectures:
            fail(f"{label}: executable architectures are {architectures!r}, "
                 f"expected {expected_architectures!r}")
        record = {
            "app": str(app),
            "executable": str(executable),
            "executable_sha256": digest,
            "bundle_short_version": short,
            "bundle_version": info.get("CFBundleVersion"),
            "bundle_identifier": info.get("CFBundleIdentifier"),
            "minimum_system_version": info.get("LSMinimumSystemVersion"),
            "architectures": architectures,
        }
        if check_minimum:
            minimum = must(["/bin/bash", str(self.minimum_check), str(executable)],
                           env=self.launch_env(), timeout=60)
            record["minimum_check"] = minimum.stdout.strip().splitlines()[-1]
        self.log(f"verified {label}", app=app.name, sha256=digest, version=short)
        return record

    def attach_dmg(self, dmg: Path, mount: Path, expected_sha: str, label: str) -> dict:
        regular_file(dmg, f"{label} DMG")
        digest = sha256_file(dmg)
        if digest != expected_sha:
            fail(f"{label}: DMG sha256 {digest} != expected {expected_sha}")
        if mount.exists():
            fail(f"{label}: mount point already exists: {mount}")
        mount.mkdir(mode=0o700)
        log_path = self.root / "logs" / f"{label}-hdiutil-attach.log"
        completed = result([str(HDIUTIL), "attach", "-readonly", "-nobrowse", "-noautoopen",
                            "-mountpoint", str(mount), str(dmg)], timeout=180)
        log_path.write_text(completed.stdout + completed.stderr, encoding="utf-8")
        if completed.returncode != 0:
            fail(f"{label}: hdiutil attach failed; see {log_path.name} in evidence logs")
        self.mounts.append(mount)
        self.log(f"mounted {label} read-only", dmg=dmg.name, sha256=digest)
        return {"dmg": dmg.name, "dmg_bytes": dmg.stat().st_size, "dmg_sha256": digest,
                "mount": str(mount)}

    def detach_dmg(self, mount: Path) -> None:
        if mount not in self.mounts:
            return
        completed = result([str(HDIUTIL), "detach", str(mount)], timeout=120)
        if completed.returncode != 0:
            completed = result([str(HDIUTIL), "detach", "-force", str(mount)], timeout=120)
        if completed.returncode != 0:
            fail(f"hdiutil detach failed for {mount}: {completed.stderr[-1000:]}")
        self.mounts.remove(mount)
        self.log("detached DMG", mount=mount.name)

    def install(self, side: str, install_app: Path, backup: Path | None,
                previous_name: str | None, label: str) -> dict:
        info = self.manifest[side]
        dmg = within(self.source, self.manifest_path.parent / info["dmg"], f"{side} DMG")
        mount = self.root / "mnt" / f"{label}"
        mounted = self.attach_dmg(dmg, mount, info["dmg_sha256"], label)
        try:
            mounted_app = mount / "Alloto.app"
            mounted_app_record = self.inspect_app(mounted_app, info["app_executable_sha256"],
                                                  info["version"], f"{label} DMG-mounted",
                                                  check_minimum=False)
            previous = None
            if install_app.exists() or install_app.is_symlink():
                if backup is None or previous_name is None:
                    fail(f"{label}: install target already exists and no backup was requested")
                backup = within(self.root, backup, "backup app")
                if backup.exists():
                    fail(f"{label}: backup target already exists: {backup}")
                backup.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                os.replace(install_app, backup)
                previous = self.inspect_app(
                    backup, self._expected_previous_sha(previous_name),
                    self._expected_previous_version(previous_name),
                    f"{label} previous backup", check_minimum=False,
                )
                self.log("moved previous install aside", path=backup.name)
            install_app.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            completed = result([str(DITTO), str(mounted_app), str(install_app)], timeout=180)
            if completed.returncode != 0:
                fail(f"{label}: ditto install failed: {completed.stderr[-1000:]}")
            installed_app_record = self.inspect_app(install_app, info["app_executable_sha256"],
                                                    info["version"], f"{label} installed")
            self.detach_dmg(mount)
            self.log(f"installed {label} into the isolated Applications root",
                     path=install_app, sha256=installed_app_record["executable_sha256"])
            return {
                "mounted": mounted,
                "mounted_app": mounted_app_record,
                "installed_app": installed_app_record,
                "previous": previous,
                "install_path": str(install_app),
            }
        except Exception:
            self.detach_dmg(mount)
            raise

    def _expected_previous_sha(self, name: str) -> str:
        side = "old" if "old" in name.lower() else "new"
        return self.manifest[side]["app_executable_sha256"]

    def _expected_previous_version(self, name: str) -> str:
        side = "old" if "old" in name.lower() else "new"
        return self.manifest[side]["version"]

    def isolated_inventory(self) -> dict:
        return {
            "home": tree_fingerprint(self.root / "home", max_depth=6),
            "app_state": tree_fingerprint(self.root / "app-state", max_depth=6),
        }

    def network_control(self) -> str:
        if not SANDBOX_EXEC.exists():
            fail("sandbox-exec is unavailable")
        probe = """
import errno, socket, sys
for label, family, host, port in (('IPv4', socket.AF_INET, '127.0.0.1', sys.argv[1]),
                                  ('IPv6', socket.AF_INET6, '::1', sys.argv[2])):
    with socket.socket(family, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        try:
            conn.connect((host, int(port)))
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
            print(f'{label}={errno.errorcode[exc.errno]}')
        else:
            print(f'{label}=connected')
"""
        with socket_guard() as (v4, v6):
            command = [sys.executable, "-I", "-B", "-c", probe,
                       str(v4), str(v6)]
            outside_before = must(command, env=self.launch_env(), timeout=15).stdout
            inside = result([str(SANDBOX_EXEC), "-f", str(self.profile), *command],
                            env=self.launch_env(), timeout=15)
            if inside.returncode != 0:
                fail(f"sandboxed loopback control failed: {inside.stderr[-1000:]}")
            outside_after = must(command, env=self.launch_env(), timeout=15).stdout
        expected_outside = "IPv4=connected\nIPv6=connected\n"
        if outside_before != expected_outside or outside_after != expected_outside:
            fail("unsandboxed loopback controls were not reachable before and after the denial check")
        if re.fullmatch(r"IPv4=(EPERM|EACCES)\nIPv6=(EPERM|EACCES)\n", inside.stdout) is None:
            fail(f"sandbox did not deny both loopback connects: {inside.stdout!r}")
        observed = " ".join(inside.stdout.splitlines())
        self.log("network deny profile verified", observed=observed)
        return observed

    def window_line(self, helper: Path, pid: int, label: str) -> tuple[str | None, str]:
        completed = result([*self.swift_command(helper), str(pid)],
                           env=self.swift_env(), timeout=60)
        if completed.returncode != 0:
            return None, (completed.stderr.strip() or f"exit {completed.returncode}")[-500:]
        line = completed.stdout.strip()
        fields = line.split()
        if len(fields) not in (4, 5):
            return None, f"unexpected lookup output: {line!r}"
        try:
            window_id = int(fields[0])
            owner = int(fields[1])
            width = int(fields[2])
            height = int(fields[3])
        except ValueError:
            return None, f"non-numeric lookup output: {line!r}"
        if window_id <= 0 or owner != pid or width <= 0 or height <= 0:
            return None, f"lookup did not prove pid {pid}: {line!r}"
        if len(fields) == 5 and fields[4] != "foreground=true":
            return None, f"unexpected foreground field: {line!r}"
        return line, ""

    def proven_absent_window(self, pid: int, label: str) -> dict:
        """Prove absence positively: the helper must report exactly no window.

        A helper crash or an unexpected candidate set is an error, not evidence
        that the window is gone.
        """
        completed = result([*self.swift_command(self.window_helper), str(pid)],
                           env=self.swift_env(), timeout=60)
        message = completed.stderr.strip()
        expected = f"no on-screen layer-0 window owned by pid {pid}"
        if completed.returncode != 3 or message != expected:
            fail(f"{label}: absence of a window for pid {pid} was not positively proven "
                 f"(exit {completed.returncode}, stderr {message!r})")
        return {"result": "absent", "exit_code": 3, "lookup": message}

    def wait_for_window(self, pid: int, timeout: int = 45) -> dict:
        deadline = time.monotonic() + timeout
        owned: str | None = None
        owned_reason = "no window lookup attempted"
        while time.monotonic() < deadline:
            if not process_alive(pid):
                fail(f"installed app exited before a window was proven (pid {pid})")
            foreground, foreground_reason = self.window_line(self.foreground_helper, pid, "foreground")
            if foreground:
                return {"mode": "foreground", "line": foreground,
                        "window_id": foreground.split()[0], "foreground": True}
            window, window_reason = self.window_line(self.window_helper, pid, "window-id")
            if window:
                owned = window
                owned_reason = ""
            else:
                owned_reason = window_reason or foreground_reason
            time.sleep(1)
        if owned:
            self.log("window ownership proven without foreground activation", line=owned)
            return {"mode": "owned-not-frontmost", "line": owned,
                    "window_id": owned.split()[0], "foreground": False}
        fail(f"could not prove an installed-PID window within {timeout}s: {owned_reason}")

    def try_screenshot(self, pid: int, window_id: str, label: str) -> dict:
        destination = self.root / "shots" / f"{label}.png"
        destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        completed = result([str(SCREENCAPTURE), "-x", f"-l{window_id}", str(destination)], timeout=30)
        if completed.returncode != 0 or not destination.exists() or destination.stat().st_size == 0:
            self.log("window screenshot unavailable", label=label,
                     returncode=completed.returncode, error=completed.stderr.strip()[-300:])
            return {"ok": False, "returncode": completed.returncode,
                    "error": completed.stderr.strip()[-500:]}
        dimensions = result([str(SIPS), "-g", "pixelWidth", "-g", "pixelHeight", str(destination)],
                            timeout=20)
        width = re.search(r"pixelWidth: (\d+)", dimensions.stdout)
        height = re.search(r"pixelHeight: (\d+)", dimensions.stdout)
        if not width or not height or int(width.group(1)) <= 0 or int(height.group(1)) <= 0:
            return {"ok": False, "error": "screencapture produced no readable dimensions"}
        record = {"ok": True, "file": f"screenshots/{label}.png",
                  "bytes": destination.stat().st_size, "sha256": sha256_file(destination),
                  "dimensions": f"{width.group(1)}x{height.group(1)}"}
        shutil.copyfile(destination, self.shots_dir / destination.name)
        self.log("captured the proven PID-owned window only", label=label,
                 dimensions=record["dimensions"], sha256=record["sha256"])
        return record

    def launch(self, label: str, installed_app: Path, expected_version: str, *,
               env: dict[str, str] | None = None, profile: Path | None = None,
               environment_mode: str = "isolated") -> dict:
        if environment_mode not in ("isolated", "native"):
            fail(f"{label}: unknown environment mode {environment_mode!r}")
        executable = regular_file(installed_app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        launch_env = env or self.launch_env()
        sandbox_profile = profile or self.profile
        out_log = self.root / "logs" / f"{label}.out.log"
        err_log = self.root / "logs" / f"{label}.err.log"
        self.log(f"launching {label} with zero arguments under the "
                 f"{environment_mode} environment and the network deny profile")
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            process = subprocess.Popen(
                [str(SANDBOX_EXEC), "-f", str(sandbox_profile), str(executable)],
                cwd=str(self.root / "cwd"), env=launch_env,
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
        self.children.add(process.pid)
        self.processes[process.pid] = process
        try:
            window = self.wait_for_window(process.pid)
        except Exception:
            self.stop_process(process.pid)
            raise
        pid = process.pid
        if not process_alive(pid):
            fail(f"{label}: installed app exited right after the window proof")
        runtime_path = proc_pidpath(pid)
        if os.path.realpath(runtime_path) != os.path.realpath(executable):
            fail(f"{label}: running executable is {runtime_path}, not the installed {executable}")
        ps = result([str(PS), "-p", str(pid), "-o", "pid=,ppid=,lstart=,etime=,comm="], timeout=20)
        environment = result([str(PS), "eww", "-p", str(pid), "-o", "command="], timeout=20).stdout
        env_witness = {}
        for name in ("HOME", "CFFIXED_USER_HOME", "TMPDIR", "XDG_CONFIG_HOME"):
            match = re.search(rf"(?:^|\s){name}=([^\s]+)", environment)
            env_witness[name] = match.group(1) if match else None
        if environment_mode == "isolated":
            for name, value in env_witness.items():
                if value is not None and not value.startswith(str(self.root)):
                    fail(f"{label}: running process has unisolated {name}={value!r}")
            if all(value is None for value in env_witness.values()):
                env_witness["note"] = ("ps did not expose the launched environment; isolated "
                                       "values are recorded from the harness")
        else:
            if env_witness.get("HOME") not in (None, str(self.native_home)):
                fail(f"{label}: native launch HOME is {env_witness.get('HOME')!r}, "
                     f"expected the effective account home {self.native_home}")
            if env_witness.get("CFFIXED_USER_HOME") not in (None, str(self.native_home)):
                fail(f"{label}: native launch has a redirected CFFIXED_USER_HOME="
                     f"{env_witness.get('CFFIXED_USER_HOME')!r}")
            if all(value is None for value in env_witness.values()):
                env_witness["note"] = ("ps did not expose the launched environment; it was "
                                       "launched with the effective account home from getpwuid")
        bundle = read_plist(regular_file(installed_app / "Contents" / "Info.plist",
                                        f"{label} Info.plist"))
        version = bundle.get("CFBundleShortVersionString")
        if version != expected_version:
            fail(f"{label}: running bundle version {version!r} != {expected_version!r}")
        network_sockets = result([str(LSOF), "-nP", "-a", "-p", str(pid), "-i"], timeout=20)
        screenshot = self.try_screenshot(pid, window["window_id"], label)
        record = {
            "pid": pid,
            "window": window,
            "ps": ps.stdout.strip(),
            "proc_pidpath": runtime_path,
            "installed_executable": str(executable),
            "runtime_bundle_version": version,
            "runtime_bundle_version_key": "CFBundleShortVersionString",
            "environment_mode": environment_mode,
            "environment_witness": env_witness,
            "network_sockets": network_sockets.stdout.strip() or "(none)",
            "stdout_log": out_log.name,
            "stderr_log": err_log.name,
            "screenshot": screenshot,
        }
        self.log(f"proved running {label} PID", pid=pid, version=version,
                 window=window["line"], executable=runtime_path)
        return {"record": record, "pid": pid}

    def stop_process(self, pid: int, timeout: int = 15) -> dict:
        process = self.processes.get(pid)
        if process is None:
            if not process_alive(pid):
                self.children.discard(pid)
                return {"pid": pid, "was_alive": False, "signal": None, "exit_status": None}
        elif process.poll() is not None:
            self.children.discard(pid)
            self.processes.pop(pid, None)
            return {"pid": pid, "was_alive": False, "signal": None,
                    "exit_status": process.returncode}
        os.kill(pid, signal.SIGTERM)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if process is not None:
                if process.poll() is not None:
                    break
            elif not process_alive(pid):
                break
            time.sleep(0.2)
        forced = False
        if (process.poll() is None) if process is not None else process_alive(pid):
            os.kill(pid, signal.SIGKILL)
            forced = True
            if process is not None:
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    pass
            else:
                time.sleep(0.5)
        if process is not None:
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        if (process.poll() is None) if process is not None else process_alive(pid):
            fail(f"process {pid} is still alive after SIGTERM and SIGKILL")
        exit_status = process.returncode if process is not None else None
        self.children.discard(pid)
        self.processes.pop(pid, None)
        self.log("stopped installed process", pid=pid, forced=forced, exit_status=exit_status)
        return {"pid": pid, "was_alive": True, "signal": "SIGKILL" if forced else "SIGTERM",
                "exit_status": exit_status, "still_alive": False}

    def stop_and_verify(self, label: str, installed_app: Path, launch: dict) -> dict:
        pid = launch["pid"]
        stopped = self.stop_process(pid)
        absent = self.proven_absent_window(pid, f"{label} stopped")
        stopped["window_after_stop"] = "absent"
        stopped["window_lookup_after_stop"] = absent["lookup"]
        stopped["window_lookup_exit_code"] = absent["exit_code"]
        self.log(f"confirmed {label} process is gone", pid=pid, signal=stopped["signal"])
        return stopped

    def controlled_failed_first_launch(self, label: str, installed_app: Path, *,
                                       env: dict[str, str] | None = None,
                                       profile: Path | None = None) -> dict:
        executable = regular_file(installed_app / "Contents" / "MacOS" / "alloto-desktop",
                                  f"{label} executable")
        authentic = self.inspect_app(installed_app,
                                     sha256_file(executable),
                                     read_plist(installed_app / "Contents" / "Info.plist")
                                     .get("CFBundleShortVersionString", ""),
                                     f"{label} authentic before fault injection",
                                     check_minimum=False)
        executable.write_text("#!/bin/sh\nexit 23\n", encoding="utf-8")
        os.chmod(executable, 0o755)
        injected_sha = sha256_file(executable)
        out_log = self.root / "logs" / f"{label}-failed.out.log"
        err_log = self.root / "logs" / f"{label}-failed.err.log"
        self.log(f"injecting a controlled first-launch failure into the installed {label} copy only")
        started = time.monotonic()
        with out_log.open("xb") as stdout, err_log.open("xb") as stderr:
            process = subprocess.Popen(
                [str(SANDBOX_EXEC), "-f", str(profile or self.profile), str(executable)],
                cwd=str(self.root / "cwd"), env=env or self.launch_env(),
                stdout=stdout, stderr=stderr, start_new_session=True,
            )
        self.children.add(process.pid)
        try:
            exit_code = process.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.stop_process(process.pid)
            fail(f"{label}: injected failure did not exit within 20 seconds")
        self.children.discard(process.pid)
        elapsed = time.monotonic() - started
        if exit_code != 23:
            fail(f"{label}: injected failure exited {exit_code}, expected exactly 23")
        absent = self.proven_absent_window(process.pid, f"{label} failure")
        record = {
            "authentic_installed_executable_sha256": authentic["executable_sha256"],
            "injected_executable_sha256": injected_sha,
            "exit_code": exit_code,
            "elapsed_seconds": round(elapsed, 3),
            "window_after_failure": "absent",
            "window_lookup_after_failure": absent["lookup"],
            "window_lookup_exit_code": absent["exit_code"],
            "stdout_log": out_log.name,
            "stderr_log": err_log.name,
            "fault_scope": "installed copy only; the DMG and the old backup were not modified",
        }
        self.log("observed controlled first-launch failure", exit_code=exit_code,
                 injected_sha256=injected_sha)
        return record

    def restore_old(self, failed_app: Path, old_backup: Path, install_app: Path,
                    label: str) -> dict:
        if not old_backup.is_dir() or old_backup.is_symlink():
            fail(f"{label}: verified old backup is missing: {old_backup}")
        failed_destination = self.root / "backup" / f"{failed_app.name}-{label}-faulted.app"
        if failed_destination.exists():
            fail(f"{label}: faulted app destination already exists: {failed_destination}")
        os.replace(failed_app, failed_destination)
        os.replace(old_backup, install_app)
        old_sha = self.manifest["old"]["app_executable_sha256"]
        record = self.inspect_app(install_app, old_sha, self.manifest["old"]["version"],
                                  f"{label} restored old version")
        self.log("restored the verified old app to the same install path",
                 path=install_app, sha256=record["executable_sha256"])
        return {"restored_app": record, "faulted_app": str(failed_destination)}

    def run_persistence_upgrade_scenario(self) -> dict:
        """Old settings -> normal quit/reopen -> same-path new overlay -> verify."""
        section = "scenario_persistence_upgrade"
        plan = self.preferences_plan
        old_info = self.manifest["old"]
        new_info = self.manifest["new"]
        second = plan["second_change"]
        self.record(section, "plan", plan)
        self.record(section, "baseline", self.native_preferences_baseline())
        self.record(section, "gui_environment", self.prepare_gui_environment())
        self.record(section, "input_trust", self.gui_input_trust())
        self.phase_screenshots = {}
        install_app = self.root / "Applications" / "Alloto.app"
        self.record(section, "old_install", self.install("old", install_app, None, None,
                                                         "persist-old"))
        old_launch = self.launch("persist-old-zero-arg", install_app, old_info["version"],
                                 env=self.native_env(), profile=self.native_profile,
                                 environment_mode="native")
        self.record(section, "old_launch", old_launch["record"])
        if self.native_preferences.exists() or self.native_preferences.is_symlink():
            fail("the first launch created the preferences file without a user change")
        self.record(section, "first_launch_created_no_preferences", True)
        self.record(section, "old_initial_language", self.gui_verify_language(
            old_launch["pid"], plan["language"]["system_value"], "old-initial-language"))
        self.record(section, "old_about", self.gui_verify_about_version(
            old_launch["pid"], old_info["version"], "old-about"))
        if self.native_preferences.exists() or self.native_preferences.is_symlink():
            fail("reading the ordinary window created the preferences file without a user change")
        self.record(section, "old_language_choice", self.gui_select_language(
            old_launch["pid"], plan["language"]["selected_value"], "old-language"))
        after_language = self.parse_native_preferences("after-language")
        self.record(section, "preferences_after_language", after_language)
        self.record(section, "old_remember_choice", self.gui_change_row(
            old_launch["pid"], "remember_choice"))
        after_old_changes = self.parse_native_preferences("after-old-changes")
        self.assert_native_values("after-old-changes", after_old_changes, {
            plan["language"]["field"]: plan["language"]["selected_value"],
            plan["remember_choice"]["field"]: plan["remember_choice"]["value"],
        })
        self.record(section, "preferences_after_old_changes", after_old_changes)
        # This is the only baseline the recovery leg may be seeded from. It was
        # produced by the old version's real GUI before any new DMG was
        # installed, so it predates every successful new-version launch.
        baseline_bytes = after_old_changes["raw"].encode("utf-8")
        baseline_digest = sha256_file_bytes(baseline_bytes)
        if baseline_digest != after_old_changes["sha256"] or not baseline_bytes:
            fail("the old GUI baseline digest does not match the parsed record")
        self.persist_baseline = after_old_changes
        self.persist_baseline_bytes = baseline_bytes
        self.record(section, "old_gui_baseline", {
            "sha256": baseline_digest,
            "bytes": len(baseline_bytes),
            "values": after_old_changes["values"],
            "created_by": "the old version's ordinary window through synthetic GUI input",
            "captured_before_new_install": True,
            "seeded_or_synthesized": False,
        })
        old_quit = self.native_quit(old_launch["pid"], "persist-old")
        self.assert_normal_quit("persist-old", old_quit)
        self.record(section, "old_quit", old_quit)

        old_relaunch = self.launch("persist-old-relaunch", install_app, old_info["version"],
                                   env=self.native_env(), profile=self.native_profile,
                                   environment_mode="native")
        self.record(section, "old_relaunch", old_relaunch["record"])
        self.record(section, "old_relaunch_about", self.gui_verify_about_version(
            old_relaunch["pid"], old_info["version"], "old-relaunch-about"))
        self.record(section, "old_relaunch_language", self.gui_verify_language(
            old_relaunch["pid"], plan["language"]["selected_value"], "old-relaunch-language"))
        after_old_relaunch = self.parse_native_preferences("after-old-relaunch")
        if after_old_relaunch["sha256"] != after_old_changes["sha256"]:
            fail("reopening the old version changed the preferences file without a user change")
        self.record(section, "old_relaunch_preferences_unchanged", True)
        old_relaunch_quit = self.native_quit(old_relaunch["pid"], "persist-old-relaunch")
        self.assert_normal_quit("persist-old-relaunch", old_relaunch_quit)
        self.record(section, "old_relaunch_quit", old_relaunch_quit)

        backup = self.root / "backup" / "Alloto-old-before-persist-override.app"
        new_install = self.install("new", install_app, backup, "old", "persist-new-override")
        self.record(section, "new_override", new_install)
        if new_install["install_path"] != str(install_app):
            fail("the new version was not installed at the same install path")
        new_launch = self.launch("persist-new-zero-arg", install_app, new_info["version"],
                                 env=self.native_env(), profile=self.native_profile,
                                 environment_mode="native")
        self.record(section, "new_launch", new_launch["record"])
        self.record(section, "new_about", self.gui_verify_about_version(
            new_launch["pid"], new_info["version"], "new-about"))
        self.record(section, "new_language", self.gui_verify_language(
            new_launch["pid"], plan["language"]["selected_value"], "new-language"))
        after_new_launch = self.parse_native_preferences("after-new-launch")
        if after_new_launch["sha256"] != after_old_changes["sha256"]:
            fail("launching the new version changed the persisted preferences without a user change")
        self.record(section, "new_launch_preserved_preferences", True)
        # The second edit is an explicit English segment selection. It proves a
        # real persisted chinese -> english transition and never enables the
        # automatic updater, whose switch the ordinary launch cannot use.
        self.record(section, "new_second_change", self.gui_select_language(
            new_launch["pid"], second["value"], "new-second-change",
            segment_labels=second["segment_labels"]))
        after_second = self.parse_native_preferences("after-second-change")
        self.assert_native_values("after-second-change", after_second, {
            plan["language"]["field"]: second["value"],
            plan["remember_choice"]["field"]: plan["remember_choice"]["value"],
        })
        self.record(section, "preferences_after_second_change", after_second)
        new_quit = self.native_quit(new_launch["pid"], "persist-new")
        self.assert_normal_quit("persist-new", new_quit)
        self.record(section, "new_quit", new_quit)

        new_relaunch = self.launch("persist-new-relaunch", install_app, new_info["version"],
                                   env=self.native_env(), profile=self.native_profile,
                                   environment_mode="native")
        self.record(section, "new_relaunch", new_relaunch["record"])
        self.record(section, "new_relaunch_about", self.gui_verify_about_version(
            new_relaunch["pid"], new_info["version"], "new-relaunch-about"))
        self.record(section, "new_relaunch_language", self.gui_verify_language(
            new_relaunch["pid"], second["value"], "new-relaunch-language"))
        after_new_relaunch = self.parse_native_preferences("after-new-relaunch")
        if after_new_relaunch["sha256"] != after_second["sha256"]:
            fail("reopening the new version changed the preferences file without a user change")
        self.record(section, "new_relaunch_preferences_unchanged", True)
        self.record(section, "new_relaunch_remember_preserved", True)
        new_relaunch_quit = self.native_quit(new_relaunch["pid"], "persist-new-relaunch")
        self.assert_normal_quit("persist-new-relaunch", new_relaunch_quit)
        self.persist_upgrade_digest = after_second["sha256"]
        self.record(section, "new_relaunch_quit", new_relaunch_quit)
        self.record(section, "phase_screenshots", self.phase_screenshots)
        self.log("persistence upgrade scenario complete",
                 same_install_path=True, preferences=after_second["sha256"])
        return {"install_app": str(install_app), "old_backup": str(backup),
                "preferences": after_second}

    def seed_native_preferences(self, baseline: dict, baseline_bytes: bytes,
                                label: str) -> dict:
        """Seed this recovery leg with the old GUI's own bytes, never a guess.

        The file was produced by the old version's GUI before any new launch.
        Both the captured source and the seeded copy must have the same digest;
        nothing here invents, defaults, or rewrites a preference value.
        """
        path = self.native_preferences
        if not isinstance(baseline, dict) or not baseline_bytes:
            fail(f"{label}: no captured old GUI baseline is available")
        if sha256_file_bytes(baseline_bytes) != baseline["sha256"]:
            fail(f"{label}: the captured baseline bytes do not match the recorded digest")
        if self.prove_account_data_volume() != self.account_volume:
            fail(f"{label}: the account's local APFS Data volume proof changed")
        with self.native_preferences_parent(label) as (parent_fd, chain):
            # Darwin can report the same st_dev for / and /System/Volumes/Data.
            self.verify_native_mount(path.parent, label)
            replaced = None
            prior = self.read_native_preferences(f"{label}-replaced", parent_fd, chain,
                                                 allow_missing=True)
            if prior is not None:
                if prior["sha256"] != self.persist_upgrade_digest:
                    fail(f"{label}: refusing to replace a record not produced by this trial's upgrade leg")
                backup = self.root / "backup" / f"{label}-replaced-preferences"
                with backup.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(prior["raw"].encode("utf-8"))
                replaced = {"record": prior, "backup": str(backup)}

            # Anchor all operations to the checked parent, including when the destination is absent.
            temporary = f".{path.name}.seed"
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=parent_fd)
            try:
                with os.fdopen(fd, "wb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(baseline_bytes)
                if prior is not None:
                    os.replace(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
                else:
                    os.link(temporary, path.name, src_dir_fd=parent_fd, dst_dir_fd=parent_fd)
            finally:
                try:
                    os.unlink(temporary, dir_fd=parent_fd)
                except FileNotFoundError:
                    pass
        seeded = self.parse_native_preferences(label)
        if seeded["sha256"] != baseline["sha256"]:
            fail(f"{label}: the seeded record is not byte-identical to the old GUI baseline")
        self.log("seeded the recovery leg from the old GUI baseline", label=label,
                 sha256=seeded["sha256"])
        return {
            "path": str(path),
            "source": "byte-for-byte copy of the old version's GUI-created record captured "
                      "before any new DMG install or launch",
            "baseline_sha256": baseline["sha256"],
            "seeded_sha256": seeded["sha256"],
            "byte_identical": True,
            "seeded_values": seeded["values"],
            "replaced_upgrade_record": replaced,
            "synthesized_values": False,
        }

    def run_persistence_failed_recovery_scenario(self) -> dict:
        """Independent seeded old baseline -> new failure -> manual old restore."""
        section = "scenario_persistence_failed_recovery"
        baseline = self.persist_baseline
        baseline_bytes = self.persist_baseline_bytes
        if baseline is None or baseline_bytes is None:
            fail("the persistence recovery scenario requires the old GUI baseline")
        old_info = self.manifest["old"]
        recovery = self.root / "recovery-persist"
        (recovery / "Applications").mkdir(mode=0o700, parents=True)
        (recovery / "backup").mkdir(mode=0o700, parents=True)
        install_app = recovery / "Applications" / "Alloto.app"
        old_backup = recovery / "backup" / "Alloto-old-before-failed-override.app"
        self.record(section, "independent_install_root",
                    str(recovery.relative_to(self.root)))
        self.record(section, "old_install", self.install(
            "old", install_app, None, None, "persist-recovery-old"))
        # Seed before installing or launching the new version in this leg.
        seed = self.seed_native_preferences(baseline, baseline_bytes, "persist-recovery-seed")
        self.record(section, "seed", seed)
        seeded_launch = self.launch("persist-recovery-seeded-old-zero-arg", install_app,
                                    old_info["version"], env=self.native_env(),
                                    profile=self.native_profile,
                                    environment_mode="native")
        self.record(section, "seeded_old_launch", seeded_launch["record"])
        self.record(section, "seeded_old_language", self.gui_verify_language(
            seeded_launch["pid"], self.preferences_plan["language"]["selected_value"],
            "recovery-seeded-old-language"))
        after_seeded_launch = self.parse_native_preferences("after-seeded-old-launch")
        if after_seeded_launch["sha256"] != baseline["sha256"]:
            fail("reading the seeded old baseline changed the persisted preferences")
        self.record(section, "seeded_old_preferences_unchanged", True)
        seeded_quit = self.native_quit(seeded_launch["pid"], "persist-recovery-seeded-old")
        self.assert_normal_quit("persist-recovery-seeded-old", seeded_quit)
        self.record(section, "seeded_old_quit", seeded_quit)

        new_install = self.install("new", install_app, old_backup, "old",
                                   "persist-recovery-new")
        self.record(section, "new_override", new_install)
        if new_install["install_path"] != str(install_app):
            fail("the recovery new version was not installed at its own path")
        before_failure = self.parse_native_preferences("before-failed-first-launch")
        if before_failure["sha256"] != baseline["sha256"]:
            fail("the recovery leg did not remain on the seeded old GUI baseline")
        failed = self.controlled_failed_first_launch(
            "persist-new-first-launch-failure", install_app,
            env=self.native_env(), profile=self.native_profile)
        self.record(section, "failed_first_launch", failed)
        self.record(section, "successful_new_launch_before_failure", False)
        after_failure = self.parse_native_preferences("after-failed-first-launch")
        if after_failure["sha256"] != baseline["sha256"]:
            fail("the failed first launch changed the persisted preferences")
        self.record(section, "preferences_after_failed_launch", after_failure)
        restored = self.restore_old(install_app, old_backup, install_app, "persist-recovery")
        self.record(section, "manual_restore", restored)
        recovered_launch = self.launch("persist-recovered-old-zero-arg", install_app,
                                       old_info["version"], env=self.native_env(),
                                       profile=self.native_profile,
                                       environment_mode="native")
        self.record(section, "recovered_old_launch", recovered_launch["record"])
        self.record(section, "recovered_old_about", self.gui_verify_about_version(
            recovered_launch["pid"], old_info["version"], "recovered-old-about"))
        self.record(section, "recovered_old_language", self.gui_verify_language(
            recovered_launch["pid"], self.preferences_plan["language"]["selected_value"],
            "recovered-old-language"))
        after_recovery = self.parse_native_preferences("after-recovery")
        if after_recovery["sha256"] != baseline["sha256"]:
            fail("the manual old-version recovery changed the seeded baseline")
        self.record(section, "preferences_after_recovery", after_recovery)
        self.record(section, "state_preserved", True)
        self.record(section, "recovery_mode",
                    "independent install root seeded byte-for-byte from the old GUI baseline; "
                    "the new version was never launched successfully in this leg; manual "
                    "restore of the verified old bundle (no automatic rollback)")
        recovered_old_quit = self.native_quit(recovered_launch["pid"], "persist-recovered-old")
        self.assert_normal_quit("persist-recovered-old", recovered_old_quit)
        self.record(section, "recovered_old_quit", recovered_old_quit)
        self.log("persistence failed-launch/manual-recovery scenario complete",
                 state_preserved=True)
        return {"failed_first_launch": failed, "manual_restore": restored, "seed": seed}

    def run_replace_scenario(self) -> None:
        install_app = self.root / "Applications" / "Alloto.app"
        backup = self.root / "backup" / "Alloto-old-before-override.app"
        self.record("scenario_replace_and_launch", "old_install", self.install(
            "old", install_app, None, None, "old"))
        old_launch = self.launch("old-zero-arg", install_app,
                                 self.manifest["old"]["version"])
        old_stopped = self.stop_and_verify("old", install_app, old_launch)
        after_old_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "old_launch", old_launch["record"])
        self.record("scenario_replace_and_launch", "old_stop", old_stopped)
        self.record("scenario_replace_and_launch", "state_after_old_launch", after_old_state)

        new_install = self.install("new", install_app, backup, "old", "new-override")
        self.record("scenario_replace_and_launch", "new_override", new_install)
        if new_install["install_path"] != str(install_app):
            fail("the new version was not installed at the same install path")
        before_new_launch_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "state_after_override_before_launch",
                    before_new_launch_state)
        new_launch = self.launch("new-zero-arg", install_app, self.manifest["new"]["version"])
        new_stopped = self.stop_and_verify("new", install_app, new_launch)
        after_new_state = self.isolated_inventory()
        self.record("scenario_replace_and_launch", "new_launch", new_launch["record"])
        self.record("scenario_replace_and_launch", "new_stop", new_stopped)
        self.record("scenario_replace_and_launch", "state_after_new_launch", after_new_state)
        same_path = new_install["install_path"] == old_launch["record"]["installed_executable"].rsplit("/Contents/", 1)[0]
        self.record("scenario_replace_and_launch", "same_install_path", same_path)
        if not same_path:
            fail("old and new did not use the same install path")
        state_changed = after_old_state != before_new_launch_state or after_old_state != after_new_state
        files_after_old_launch = (regular_file_count(after_old_state["home"]) +
                                  regular_file_count(after_old_state["app_state"]))
        self.record("scenario_replace_and_launch", "isolated_state_changed", state_changed)
        self.record("scenario_replace_and_launch", "baseline_missing_state",
                    {"regular_files_after_old_launch": files_after_old_launch,
                     "state_changed_across_override": state_changed,
                     "persisted_settings_observed": files_after_old_launch > 0,
                     "note": "No regular file was created under the isolated HOME or XDG roots; "
                             "the historical builds have no ordinary preference provider. "
                             "Only replacement, zero-argument launch, and this missing-state "
                             "baseline are proven."})
        self.log("scenario A complete", same_install_path=same_path,
                 isolated_state_changed=state_changed)

    def run_recovery_scenario(self) -> None:
        recovery = self.root / "recovery"
        for name in ("Applications", "backup"):
            (recovery / name).mkdir(mode=0o700, parents=True)
        install_app = recovery / "Applications" / "Alloto.app"
        old_backup = recovery / "backup" / "Alloto-old-before-failed-override.app"
        self.record("scenario_failed_first_launch_recovery", "separate_install_root",
                    str(recovery.relative_to(self.root)))
        self.record("scenario_failed_first_launch_recovery", "old_install", self.install(
            "old", install_app, None, None, "recovery-old"))
        old_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "state_before_old_launch", old_state)
        old_launch = self.launch("recovery-old-zero-arg", install_app,
                                 self.manifest["old"]["version"])
        old_stopped = self.stop_and_verify("recovery-old", install_app, old_launch)
        baseline_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "old_launch", old_launch["record"])
        self.record("scenario_failed_first_launch_recovery", "old_stop", old_stopped)
        self.record("scenario_failed_first_launch_recovery", "state_baseline", baseline_state)

        new_install = self.install("new", install_app, old_backup, "old", "recovery-new")
        self.record("scenario_failed_first_launch_recovery", "new_override", new_install)
        failed = self.controlled_failed_first_launch("new-first-launch", install_app)
        self.record("scenario_failed_first_launch_recovery", "failed_first_launch", failed)
        state_after_failure = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "state_after_failed_launch",
                    state_after_failure)
        restored = self.restore_old(install_app, old_backup, install_app, "recovery")
        self.record("scenario_failed_first_launch_recovery", "old_restore", restored)
        recovered_launch = self.launch("recovered-old-zero-arg", install_app,
                                       self.manifest["old"]["version"])
        recovered_stopped = self.stop_and_verify("recovered-old", install_app, recovered_launch)
        after_recovery_state = self.isolated_inventory()
        self.record("scenario_failed_first_launch_recovery", "recovered_old_launch",
                    recovered_launch["record"])
        self.record("scenario_failed_first_launch_recovery", "recovered_old_stop", recovered_stopped)
        self.record("scenario_failed_first_launch_recovery", "state_after_recovery",
                    after_recovery_state)
        state_preserved = (baseline_state == state_after_failure == after_recovery_state)
        self.record("scenario_failed_first_launch_recovery", "state_preserved", state_preserved)
        if not state_preserved:
            fail("the isolated state inventory changed across the failed launch/recovery")
        self.log("scenario B complete", state_preserved=state_preserved)

    def run(self) -> None:
        guest = self.evidence["guest"]
        guest.update({
            "os": must(["sw_vers", "-productVersion"]).stdout.strip(),
            "os_build": must(["sw_vers", "-buildVersion"]).stdout.strip(),
            "uname": platform.platform(),
            "arch": platform.machine(),
            "user": must(["id", "-un"]).stdout.strip(),
            "uid": os.getuid(),
            "console_user": must(["stat", "-f", "%Su", "/dev/console"]).stdout.strip(),
            "tart_ci": os.environ.get("TART_CI"),
            "source_commit": os.environ.get("TART_CI_SOURCE_COMMIT"),
            "trial_root": str(self.root),
        })
        self.account_volume = self.prove_account_data_volume()
        guest["volume"] = self.account_volume
        guest["disk_free_bytes"] = shutil.disk_usage(self.root).free
        gui = result(["launchctl", "print", f"gui/{os.getuid()}"], timeout=20)
        if gui.returncode != 0:
            fail("no GUI session is available for the installed app")
        guest["gui_session"] = True
        self.record("isolation", "network_profile", self.network_control())
        self.record("isolation", "real_home_before", real_home_watch())
        self.record("isolation", "sandbox_profile", self.profile.read_text(encoding="utf-8"))
        if self.preferences_plan is not None:
            self.record("isolation", "native_profile",
                        self.native_profile.read_text(encoding="utf-8"))
            self.record("isolation", "native_preferences_path", str(self.native_preferences))
            self.record("isolation", "native_account_home", str(self.native_home))
        self.log("guest preflight complete", os=guest["os"], arch=guest["arch"],
                 console_user=guest["console_user"], free_bytes=guest["disk_free_bytes"])

        if self.preferences_plan is not None:
            self.run_persistence_upgrade_scenario()
            self.record("isolation", "real_home_after_persistence", real_home_watch())
            self.run_persistence_failed_recovery_scenario()
        else:
            self.run_replace_scenario()
            self.record("isolation", "real_home_after_replace", real_home_watch())
            self.run_recovery_scenario()

        before = self.evidence["isolation"]["real_home_before"]
        after = real_home_watch()
        self.record("isolation", "real_home_after", after)
        subsystem_changes = {}
        for name in ("Application Support", "Preferences", "Caches", "Keychains"):
            prior = {entry.split("|", 1)[0]: entry for entry in before[name]["entries"]}
            current = {entry.split("|", 1)[0]: entry for entry in after[name]["entries"]}
            changed = sorted(path for path in prior.keys() & current.keys()
                             if prior[path] != current[path])
            subsystem_changes[name] = {
                "observed_changed_count": len(changed),
                "observed_changed": changed[:40],
                "observed_added": sorted(current.keys() - prior.keys())[:40],
                "observed_removed": sorted(prior.keys() - current.keys())[:40],
                "window": "recorded fingerprint entries only (up to 300 per tree, depth 2/1)",
            }
        self.record("isolation", "real_home_subsystem_writes", subsystem_changes)
        observation = keychain_churn_observation(before.get("login.keychain-db"),
                                                 after.get("login.keychain-db"))
        if observation is not None:
            self.record("isolation", "login_keychain_observation", observation)
            self.log("recorded guest login keychain metadata churn consistent with idle churn "
                     "with attribution undetermined",
                     before=observation["before"], after=observation["after"])
        known_appkit = {}
        for name in ("Application Support", "Preferences", "Caches"):
            before_entries = set(alloto_named(before[name]["entries"]))
            after_entries = set(alloto_named(after[name]["entries"]))
            added = sorted(path for path in after_entries - before_entries
                           if not path.startswith("ai.alloto.desktop.plist|")
                           and not (name == "Application Support"
                                    and expected_native_app_support_entry(
                                        path, self.preferences_plan is not None)))
            removed = sorted(before_entries - after_entries)
            changed_names = {entry.split("|", 1)[0] for entry in (after_entries - before_entries)}
            if added or removed:
                fail(f"an unexpected Alloto-named entry changed in the real ~/Library/{name}: "
                     f"added={added} removed={removed}")
            if name == "Preferences" and changed_names:
                if changed_names != {"ai.alloto.desktop.plist"}:
                    fail(f"unexpected real preference files changed: {sorted(changed_names)}")
                plist = self.native_home / "Library" / "Preferences" / "ai.alloto.desktop.plist"
                if plist.is_symlink() or not plist.is_file():
                    fail(f"the AppKit preference is not a regular file: {plist}")
                with plist.open("rb") as stream:
                    values = plistlib.load(stream)
                forbidden = {"language", "remember_key", "sync_new_models", "auto_update",
                             "selected_model", "target_scope"}
                if forbidden & set(values):
                    fail(f"the AppKit preference contains product preference keys: "
                         f"{sorted(forbidden & set(values))}")
                known_appkit = {
                    "path": "~/Library/Preferences/ai.alloto.desktop.plist",
                    "keys": values,
                    "source": "AppKit preference associated with the app's bundle ID in the "
                              "disposable guest; not proof of a direct subprocess write. "
                              "It carries no product preference field and is not the native record",
                }
        self.record("isolation", "real_home_known_appkit_preference", known_appkit)
        self.record("isolation", "real_home_alloto_entries",
                    {name: alloto_named(after[name]["entries"])
                     for name in ("Application Support", "Preferences", "Caches")})
        if self.preferences_plan is not None:
            self.record("isolation", "native_preferences_final", self.native_inventory())
        self.evidence["result"] = "passed"
        self.evidence["finished_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if self.preferences_plan is not None:
            self.evidence["non_claims"] = [
                "The persistence scenario proves the approved native record, the ordinary Settings "
                "language/remember-key choices, an explicit English language selection as the second "
                "edit, normal quit+reopen, same-path overlay, and a controlled failed launch followed "
                "by a manual old-bundle restore.",
                "The second edit selects the explicit English segment (chinese -> english); it never "
                "enables automatic updates.",
                "Each edit is proven as an actual persisted transition, and each phase has a unique "
                "window-only screenshot whose before/after bytes differ.",
                "No automatic installer rollback was exercised; recovery was a manual restore of the "
                "verified old bundle from an independent install root.",
                "The recovery leg was seeded byte-for-byte from the old version's GUI-created record "
                "before any new DMG was installed or launched there; the new version was never "
                "launched successfully in that leg.",
                "The passing Settings evidence covers the Settings surface only: the language "
                "choice, the remember-key boolean, and the About row. It did not open the Key "
                "surface and showed no Key use; the trial never saves, reads, or validates any "
                "Key material, and it does not claim Keychain retention.",
                "The disposable guest's login.keychain-db metadata can change while the image is "
                "idle; if it changes during the trial it is reported as consistent with "
                "background guest churn with attribution undetermined, never as a product write.",
                "No client config, update source, gateway, or production endpoint was used.",
                "No prefilled initial preferences file, environment-path substitution, test-only "
                "product flag, or host user directory was used. The path is the disposable guest "
                "account's actual ~/Library/Application Support/Alloto/desktop/preferences resolved "
                "through getpwuid, on the account's APFS Data volume behind the firmlink (not the "
                "sealed root snapshot).",
                "The observed AppKit preference associated with the app's bundle ID in the disposable "
                "guest is ~/Library/Preferences/ai.alloto.desktop.plist "
                "(NSAutoFillHeuristicControllerEnabled=false); it is not a product setting, Key, client "
                "config, or host file.",
                "Packages were unsigned and unpublished; Gatekeeper/quarantine behavior was not tested.",
                "Windows, macOS x64, automatic updates, and real Keychain retention are not covered.",
            ]
        else:
            self.evidence["non_claims"] = [
                "No persisted ordinary settings, language, model selection, or Key was proven; "
                "the historical pair only proves replacement, zero-argument launch, and the missing-state baseline.",
                "No automatic installer rollback was exercised; recovery was a manual restore of the verified old bundle.",
                "The controlled first-launch failure was injected into the installed copy only; it was not a product crash.",
                "No update source, gateway, production endpoint, real credential, real client config, or real keychain item was used.",
                "The disposable guest's login.keychain-db metadata can change while the image is "
                "idle; if it changes during the trial it is reported as consistent with background "
                "guest churn with attribution undetermined, never as a product write.",
                "The observed AppKit preference associated with the app's bundle ID in the disposable guest was "
                "~/Library/Preferences/ai.alloto.desktop.plist (NSAutoFillHeuristicControllerEnabled=false); "
                "it is not a product setting, Key, client config, or host file. Other guest subsystem writes "
                "existed during the run and are not attributed to the app.",
                "Packages were unsigned and unpublished; Gatekeeper/quarantine behavior was not tested.",
                "Windows, macOS x64, and automatic updater behavior are not covered by this trial.",
            ]

    def cleanup(self) -> None:
        for pid in list(self.children):
            try:
                self.stop_process(pid, timeout=5)
            except Exception:
                pass
        for mount in list(self.mounts):
            try:
                self.detach_dmg(mount)
            except Exception:
                pass

    def write(self) -> None:
        if self.preferences_plan is not None:
            self.record("isolation", "title_crops", self.title_crops)
        self.evidence["finished_at"] = self.evidence.get(
            "finished_at", time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        self.evidence["log"] = self.lines
        (self.evidence_dir / "evidence.json").write_text(
            json.dumps(self.evidence, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        summary = [
            "# macOS ARM64 manual-overlay / recovery trial",
            "",
            f"- result: **{self.evidence['result']}**",
            f"- guest: macOS {self.evidence['guest'].get('os')} "
            f"({self.evidence['guest'].get('arch')}), user {self.evidence['guest'].get('user')}, "
            f"console {self.evidence['guest'].get('console_user')}, APFS "
            f"{self.evidence['guest'].get('volume', {}).get('apfs')}",
            f"- old: {self.manifest['old']['version']} @ {self.manifest['old']['commit']} "
            f"sha256 {self.manifest['old']['dmg_sha256']}",
            f"- new: {self.manifest['new']['version']} @ {self.manifest['new']['commit']} "
            f"sha256 {self.manifest['new']['dmg_sha256']}",
            "",
            "Copied evidence: `evidence.json`, `manifest.json`, `logs/`, and window-only "
            "`screenshots/` (if screen capture was permitted).",
            "",
        ]
        if self.preferences_plan is not None:
            summary.extend([
                "Scenarios: ordinary-settings upgrade (empty native baseline, GUI language and "
                "remember-key choices, normal quit/reopen, same-path overlay, an explicit English "
                "second edit) and an independent seeded recovery leg with a controlled failed new "
                "launch followed by a manual old-bundle restore.",
                f"The native record path was `{self.native_preferences}` in the disposable guest "
                "account, on its APFS Data volume; no prefilled initial file or environment-path "
                "substitution was used. The recovery leg was seeded only from the old GUI's own "
                "byte-identical record.",
                "",
                "Not claimed: automatic installer rollback, Key use or Keychain/Key material "
                "retention (the passing evidence showed the Settings surface only), real "
                "credentials/config/keychain, signed/notarized packages, automatic updater, "
                "Windows, or macOS x64.",
            ])
        else:
            summary.extend([
                "Not claimed: persisted settings/Key retention (this historical pair predates the "
                "ordinary preference provider), automatic installer rollback, real "
                "credentials/config/keychain, automatic updater, Windows, or macOS x64.",
            ])
        summary.extend([
            "",
        ])
        (self.evidence_dir / "SUMMARY.md").write_text("\n".join(summary) + "\n", encoding="utf-8")
        for name in ("logs", "shots"):
            source = self.root / name
            if source.is_dir():
                target = self.evidence_dir / ("logs" if name == "logs" else "screenshots")
                for entry in source.iterdir():
                    if entry.is_file() and not entry.is_symlink():
                        shutil.copyfile(entry, target / entry.name)
        for path in self.evidence_dir.rglob("*"):
            if path.is_file() and not path.is_symlink():
                os.chmod(path, 0o600)
        self.log(f"evidence written to {self.evidence_dir}")


class socket_guard:
    """Two live loopback listeners used only by the sandbox denial control."""

    def __init__(self) -> None:
        import socket
        self.socket = socket
        self.v4 = self.socket.socket(self.socket.AF_INET, self.socket.SOCK_STREAM)
        self.v6 = self.socket.socket(self.socket.AF_INET6, self.socket.SOCK_STREAM)
        self.v4.bind(("127.0.0.1", 0))
        self.v6.bind(("::1", 0))
        self.v4.listen(2)
        self.v6.listen(2)
        self.v4_port = self.v4.getsockname()[1]
        self.v6_port = self.v6.getsockname()[1]

    def __enter__(self) -> tuple[int, int]:
        return self.v4_port, self.v6_port

    def __exit__(self, *_) -> None:
        self.v4.close()
        self.v6.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", required=True,
                        help="build_pair.py manifest inside TART_CI_SOURCE_DIR")
    args = parser.parse_args()
    trial: Trial | None = None
    try:
        trial = Trial(args)
        trial.run()
        trial.log("trial passed")
        return 0
    except Exception as exc:
        if trial is not None:
            trial.evidence["result"] = "failed"
            trial.evidence["error"] = str(exc)
            trial.evidence["traceback"] = traceback.format_exc()
            trial.log("trial failed", error=str(exc))
        else:
            print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    finally:
        if trial is not None:
            trial.cleanup()
            trial.write()


if __name__ == "__main__":
    sys.exit(main())
