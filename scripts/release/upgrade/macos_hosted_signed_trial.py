#!/usr/bin/env python3
"""Test-only GitHub-hosted macOS ARM64 driver for a staged install/restore.

This is the host-only sibling of ``macos_signed_trial.py``. It reuses that
driver's verified staging, same-volume atomic bundle exchange, PID/window/version
proof, exact exit-23 controlled failure, and old-bundle restoration unchanged.
Only the positive host contract differs:

* the historical driver proves a disposable Tart guest (``TART_CI=1``,
  ``kern.hv_vmm_present``, a ``VirtualMac*`` model, and the Tart runner's shared
  input volume);
* this driver proves a GitHub-hosted macOS ARM64 runner instead. It requires
  every hosted marker to agree (``GITHUB_ACTIONS=true``,
  ``RUNNER_ENVIRONMENT=github-hosted``, ``RUNNER_OS=macOS``,
  ``RUNNER_ARCH=ARM64``, this repository's ``GITHUB_REPOSITORY``, a numeric run
  id/attempt, and a job name) and refuses an environment that also carries the
  Tart marker. ``--workspace`` must be a strict descendant of ``RUNNER_TEMP``
  and outside ``GITHUB_WORKSPACE``, so both lanes write only to disposable
  runner scratch on the local APFS container of ``/``.

The reused checks still run: native arm64, a GUI session, adequate free space,
and the workspace sharing the root APFS container. Two independent workspaces
are required:

* success lane: ``bootstrap(old DMG)`` then ``apply(new .app.tar.gz)``;
* failure lane: ``bootstrap(old DMG)`` then ``fail(new .app.tar.gz)`` in a
  second workspace, with the exact exit-23 first-launch fault, positively
  absent window, restored old bundle, and a proven relaunch of the old version.

It does not run on a Tart guest, a local Mac, or a self-hosted runner, and it
introduces no production key, environment, update source, install path, release,
deploy, or product route. Stdout is one machine JSON document; human status and
tracebacks go to stderr. Exit status is non-zero whenever the host or any proof
is not established.
"""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import sys
import traceback
import types
from pathlib import Path

KIND = "alloto-macos-hosted-signed-trial"
REPOSITORY = "alloto-ai/alloto-desktop"
HOSTED_ENVIRONMENT = "github-hosted"
HOSTED_OS = "macOS"
HOSTED_ARCH = "ARM64"
TART_MARKER = "TART_CI"
BASE_DRIVER_PATH = Path(__file__).resolve().with_name("macos_signed_trial.py")
RUN_ID = re.compile(r"[1-9]\d{0,19}")
JOB_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}")
OS_VERSION = re.compile(r"(\d+)(?:\.\d+)*")


def load_base_driver(path: Path = BASE_DRIVER_PATH):
    """Execute the verified signed-trial driver read-only, without bytecode.

    The historical driver is not copied or edited: the same source owns the
    archive staging, atomic swap, launch/PID/window checks, exit-23 fault, and
    restoration. It is compiled and executed in memory, as its own helper
    loading does, so this adapter cannot write a ``__pycache__`` entry before
    the hosted-runner guard has passed.
    """
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RuntimeError(f"the signed-trial driver is missing or a symlink: {path}")
    try:
        source = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise RuntimeError(f"could not read the signed-trial driver {path}: {exc}") from exc
    module = types.ModuleType("alloto_macos_signed_trial_base")
    module.__file__ = str(path)
    try:
        exec(compile(source, str(path), "exec"), module.__dict__)
    except Exception as exc:
        raise RuntimeError(f"could not load the signed-trial driver {path}: {exc}") from exc
    return module


SIGNED = load_base_driver()
DriverError = SIGNED.DriverError
fail = SIGNED.fail


def _marker(environ, name: str) -> str:
    value = environ.get(name)
    if not isinstance(value, str) or not value:
        fail(f"the GitHub-hosted runner marker {name} is not set")
    return value


def _exact_marker(environ, name: str, expected: str) -> str:
    value = environ.get(name)
    if value != expected:
        fail(
            f"the GitHub-hosted runner marker {name} must be {expected!r}, "
            f"got {value!r}"
        )
    return value


def _absolute(environ, name: str) -> Path:
    value = _marker(environ, name)
    path = Path(value)
    if not path.is_absolute():
        fail(f"the GitHub-hosted runner marker {name} must be absolute: {value!r}")
    return path


def hosted_marker_proof(environ) -> dict:
    """Prove the positive GitHub-hosted identity from environment markers only.

    Every marker is required; a missing, empty, or different value fails. The
    Tart guest marker is refused so the two host contracts cannot be confused,
    and a local shell cannot opt in by setting a single variable.
    """
    if environ.get(TART_MARKER) == "1":
        fail(
            f"this hosted trial refuses the Tart guest marker {TART_MARKER}=1; "
            "run macos_signed_trial.py inside the guest instead"
        )
    _exact_marker(environ, "GITHUB_ACTIONS", "true")
    _exact_marker(environ, "RUNNER_ENVIRONMENT", HOSTED_ENVIRONMENT)
    _exact_marker(environ, "RUNNER_OS", HOSTED_OS)
    _exact_marker(environ, "RUNNER_ARCH", HOSTED_ARCH)
    _exact_marker(environ, "GITHUB_REPOSITORY", REPOSITORY)
    run_id = _marker(environ, "GITHUB_RUN_ID")
    if RUN_ID.fullmatch(run_id) is None:
        fail(f"GITHUB_RUN_ID is not a numeric run identifier: {run_id!r}")
    attempt = _marker(environ, "GITHUB_RUN_ATTEMPT")
    if RUN_ID.fullmatch(attempt) is None:
        fail(f"GITHUB_RUN_ATTEMPT is not a numeric attempt count: {attempt!r}")
    job = _marker(environ, "GITHUB_JOB")
    if JOB_NAME.fullmatch(job) is None:
        fail(f"GITHUB_JOB is not a plain job name: {job!r}")
    _absolute(environ, "RUNNER_TEMP")
    _absolute(environ, "GITHUB_WORKSPACE")
    return {
        "kind": HOSTED_ENVIRONMENT,
        "repository": REPOSITORY,
        "run_id": run_id,
        "run_attempt": attempt,
        "job": job,
        "workflow": environ.get("GITHUB_WORKFLOW") or None,
        "runner_name": environ.get("RUNNER_NAME") or None,
        "runner_environment": HOSTED_ENVIRONMENT,
        "runner_os": HOSTED_OS,
        "runner_arch": HOSTED_ARCH,
        "proof": (
            f"GITHUB_ACTIONS=true + RUNNER_ENVIRONMENT={HOSTED_ENVIRONMENT} + "
            f"RUNNER_OS={HOSTED_OS} + RUNNER_ARCH={HOSTED_ARCH} + "
            f"GITHUB_REPOSITORY={REPOSITORY} + numeric run id/attempt and job name"
        ),
    }


def hosted_scratch_proof(workspace, environ) -> dict:
    """Prove the workspace is disposable runner scratch, not source or root.

    Each lane uses its own strict descendant of ``RUNNER_TEMP``, outside the
    checked-out ``GITHUB_WORKSPACE``. This function proves one lane and never
    creates a path.
    """
    workspace = Path(workspace).resolve()
    runner_temp = _absolute(environ, "RUNNER_TEMP").resolve()
    source = _absolute(environ, "GITHUB_WORKSPACE").resolve()
    if workspace == runner_temp or runner_temp not in workspace.parents:
        fail(f"--workspace must be a strict descendant of RUNNER_TEMP: {workspace}")
    if (
        workspace == source
        or source in workspace.parents
        or workspace in source.parents
    ):
        fail(f"--workspace must be outside the checked-out GITHUB_WORKSPACE: {workspace}")
    return {
        "workspace": str(workspace),
        "runner_temp": str(runner_temp),
        "source": str(source),
    }


def hosted_local_proof(*, machine: str, os_version: str, os_build: str,
                       gui_available: bool, free_bytes: int) -> dict:
    """Prove the local host preconditions this adapter still needs."""
    if machine != "arm64":
        fail(f"this trial requires native macOS arm64, not {machine!r}")
    match = OS_VERSION.fullmatch(os_version)
    if match is None or int(match.group(1)) < 12:
        fail(f"the hosted runner macOS version is unusable: {os_version!r}")
    if not gui_available:
        fail("no GUI session is available for the installed app")
    if free_bytes < SIGNED.MIN_FREE_BYTES:
        fail(f"less than {SIGNED.MIN_FREE_BYTES} bytes free in the owned workspace")
    return {
        "os": os_version,
        "os_build": os_build,
        "arch": machine,
        "gui_session": True,
        "disk_free_bytes": free_bytes,
    }


def verify_hosted_runner(workspace, environ=None) -> dict:
    """Prove the positive hosted markers, scratch, and local preconditions."""
    environ = os.environ if environ is None else environ
    markers = hosted_marker_proof(environ)
    scratch = hosted_scratch_proof(workspace, environ)
    raw_temp = Path(environ["RUNNER_TEMP"])
    if raw_temp.is_symlink():
        fail(f"RUNNER_TEMP must not be a symlink: {raw_temp}")
    if not raw_temp.is_dir():
        fail(f"RUNNER_TEMP is missing: {raw_temp}")
    if raw_temp.stat().st_uid != os.getuid():
        fail(f"RUNNER_TEMP is not owned by the current user: {raw_temp}")
    os_version = SIGNED.HELPERS.must(["sw_vers", "-productVersion"]).stdout.strip()
    os_build = SIGNED.HELPERS.must(["sw_vers", "-buildVersion"]).stdout.strip()
    gui = SIGNED.HELPERS.result(
        ["launchctl", "print", f"gui/{os.getuid()}"], timeout=20
    )
    free = shutil.disk_usage(workspace).free
    local = hosted_local_proof(
        machine=platform.machine(),
        os_version=os_version,
        os_build=os_build,
        gui_available=gui.returncode == 0,
        free_bytes=free,
    )
    console_user = SIGNED.HELPERS.must(
        ["stat", "-f", "%Su", "/dev/console"]
    ).stdout.strip()
    record = {**markers, **scratch, **local,
              "uid": os.getuid(), "console_user": console_user}
    record["proof"] = (
        f"{markers['proof']} + a GUI session, {SIGNED.MIN_FREE_BYTES} free bytes, "
        "and scratch under RUNNER_TEMP"
    )
    return record


def _filesystem(volume: dict) -> str:
    return str(volume.get("FilesystemType", "")) or str(
        volume.get("FilesystemName", "")
    )


class HostedTrial(SIGNED.MacSignedTrial):
    """The verified signed-trial phases behind a GitHub-hosted host contract.

    Every security-sensitive operation is inherited unchanged. This subclass
    only replaces the Tart guest proof with the hosted marker/scratch proof and
    labels the evidence as a hosted host.
    """

    def verify_guest(self) -> None:
        host = verify_hosted_runner(self.workspace)
        volume = self.prove_workspace_volume()
        root_volume = volume["root"]
        workspace_volume = volume["workspace"]
        host["volume"] = {
            "filesystem": _filesystem(root_volume),
            "mount_point": root_volume.get("MountPoint"),
            "device": root_volume.get("DeviceIdentifier"),
            "apfs_container": root_volume.get("APFSContainerReference"),
        }
        host["workspace_volume"] = {
            "filesystem": _filesystem(workspace_volume),
            "mount_point": workspace_volume.get("MountPoint"),
            "device": workspace_volume.get("DeviceIdentifier"),
            "apfs_container": workspace_volume.get("APFSContainerReference"),
        }
        host["proof"] = (
            f"{host['proof']} + the workspace shares the local APFS container of /"
        )
        self.guest = host
        self.log(
            "positive GitHub-hosted ARM64 runner verified",
            run_id=host["run_id"],
            job=host["job"],
            arch=host["arch"],
        )

    def common(self, phase: str, status: str, version: str,
               executable_sha256: str, proof: dict, old: dict | None = None) -> dict:
        result = super().common(
            phase, status, version, executable_sha256, proof, old
        )
        host = result.pop("guest", None)
        result["kind"] = KIND
        result["host"] = host
        return result


def main(argv: list[str] | None = None) -> int:
    args = SIGNED.parse_args(sys.argv[1:] if argv is None else argv)
    trial: HostedTrial | None = None
    try:
        trial = HostedTrial(args)
        result = trial.run()
    except Exception as exc:
        result = {
            "schema": SIGNED.SCHEMA,
            "kind": KIND,
            "phase": args.phase,
            "status": "failed",
            "error": str(exc),
        }
        print(json.dumps(result, indent=2, sort_keys=True))
        traceback.print_exc(file=sys.stderr)
        return 1
    finally:
        if trial is not None:
            trial.cleanup()
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
