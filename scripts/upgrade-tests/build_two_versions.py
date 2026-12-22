#!/usr/bin/env python3
"""Build one side (pinned old or checked-out new) of the V two-version pair.

The tool only calls the repository's existing guarded packaging entry points
(`scripts/release/package-macos.sh` / `package-windows.ps1`) on source snapshots
inside an explicit disposable root. It never installs, mounts, launches, or
upgrades the produced packages, and it never touches a real client config,
credential, keychain item, or production update source.

Old and new are built as two separate jobs on separate fresh hosted runners.
This is required on Windows: the packaging validator reserves
`%LOCALAPPDATA%\\.cargo-packager` and refuses a second native run in the same
account. The workflow therefore splits the platform/version matrix with
`target` + `side` labels and never builds both versions in one account, reuses
a cache, or modifies the packaging script. Each job records one side's
filename, bytes, and SHA-256; pairing is by the target + side labels, and one
side alone is never a completed two-version build.

On a GitHub-hosted runner it snapshots the requested commit (the pinned old
commit or HEAD), injects the distinct packaging version into the copy only,
builds one unsigned payload, and records filename, bytes, SHA-256, and (on
macOS) the app bundle's version witness. The committed matrix is never edited:
the result is a separate evidence file and a job summary.

Installed upgrade behavior is not claimed. The build evidence status is
`built-not-installed`; every installed-upgrade matrix cell stays blocked until
U/I/J (and #17 for undo) land.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
DEFAULT_MATRIX = HERE / "matrix.json"
sys.path.insert(0, str(HERE))

import upgrade_matrix as um  # noqa: E402


def _run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> str:
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise um.HarnessError(
            f"command failed ({result.returncode}): {' '.join(command)}\n"
            f"stdout tail:\n{result.stdout[-2000:]}\nstderr tail:\n{result.stderr[-2000:]}"
        )
    return result.stdout.strip()


def git_commit(repo: Path, ref: str) -> str:
    output = _run(["git", "-C", str(repo), "rev-parse", "--verify", f"{ref}^{{commit}}"], cwd=repo)
    if not um.FULL_SHA.fullmatch(output):
        raise um.HarnessError(f"git did not resolve {ref!r} to a commit: {output!r}")
    return output


def require_clean_tree(repo: Path) -> None:
    dirty = _run(["git", "-C", str(repo), "status", "--porcelain"], cwd=repo)
    if dirty:
        raise um.HarnessError("the source tree is not clean; refusing to snapshot uncommitted content")


def snapshot_source(repo: Path, commit: str, destination: Path) -> tuple[Path, str]:
    if destination.exists():
        raise um.HarnessError(f"snapshot destination already exists: {destination}")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tar_path = destination.with_suffix(".tar")
    with tar_path.open("xb") as stream:
        result = subprocess.run(
            ["git", "-C", str(repo), "archive", "--format=tar", commit],
            cwd=repo,
            stdout=stream,
            stderr=subprocess.PIPE,
        )
    if result.returncode != 0:
        raise um.HarnessError(f"git archive failed for {commit}: {result.stderr.decode('utf-8', 'replace')[-2000:]}")
    digest = um.sha256_file(tar_path)
    destination.mkdir(mode=0o700)
    safe_extract(tar_path, destination)
    tar_path.unlink()
    return destination, digest


def safe_extract(tar_path: Path, destination: Path) -> None:
    destination = destination.resolve()
    with tarfile.open(tar_path, "r:") as archive:
        for member in archive.getmembers():
            relative = Path(member.name)
            if relative.is_absolute() or ".." in relative.parts:
                raise um.HarnessError(f"archive member escapes the destination: {member.name!r}")
            target = (destination / relative).resolve(strict=False)
            try:
                target.relative_to(destination)
            except ValueError as exc:
                raise um.HarnessError(f"archive member escapes the destination: {member.name!r}") from exc
            if member.issym() or member.islnk():
                raise um.HarnessError(f"archive member is a link, which this harness refuses: {member.name!r}")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
                os.chmod(target, member.mode & 0o777)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                source = archive.extractfile(member)
                if source is None:
                    raise um.HarnessError(f"archive member has no data: {member.name!r}")
                with source, target.open("xb") as stream:
                    shutil.copyfileobj(source, stream)
                os.chmod(target, member.mode & 0o777)
            else:
                raise um.HarnessError(f"archive member is not a regular file or directory: {member.name!r}")


def _replace_section_version(text: str, section: str, version: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    in_section = False
    replaced = False
    for index, line in enumerate(lines):
        stripped = line.strip()
        if re.fullmatch(rf"\[\s*{re.escape(section)}\s*\]", stripped):
            in_section = True
            continue
        if in_section and stripped.startswith("["):
            break
        if in_section and re.match(r"^version\s*=", stripped):
            lines[index] = re.sub(
                r"^(\s*version\s*=\s*)\"[^\"]*\"",
                rf'\g<1>"{version}"',
                line,
                count=1,
            )
            replaced = True
            break
    return "".join(lines), replaced


def _replace_first_top_level_version(text: str, version: str) -> tuple[str, bool]:
    lines = text.splitlines(keepends=True)
    for index, line in enumerate(lines):
        if re.match(r"^version\s*=", line):
            lines[index] = re.sub(
                r"^(\s*version\s*=\s*)\"[^\"]*\"",
                rf'\g<1>"{version}"',
                line,
                count=1,
            )
            return "".join(lines), True
    return text, False


def _workspace_versioned_packages(repo: Path) -> set[str] | None:
    """Names of workspace members whose version follows the app version.

    A path dependency can add its own local package to the root lock without
    following `[workspace.package].version` (for example the standalone
    alloto-updater workspace). Only members that explicitly inherit the
    workspace version are stamped. `None` means the manifest has no usable
    member list, so the historical lock-version match is retained for older
    fixtures.
    """
    import tomllib

    manifest = tomllib.loads((repo / "Cargo.toml").read_text(encoding="utf-8"))
    members = manifest.get("workspace", {}).get("members", [])
    if not isinstance(members, list) or not members:
        return None
    names: set[str] = set()
    for member in members:
        member_manifest = repo / str(member) / "Cargo.toml"
        if not member_manifest.is_file():
            continue
        package = tomllib.loads(member_manifest.read_text(encoding="utf-8")).get("package", {})
        version = package.get("version")
        if isinstance(version, dict) and version.get("workspace") is True and isinstance(package.get("name"), str):
            names.add(package["name"])
    return names


def _patch_lockfile(
    text: str,
    old_version: str,
    new_version: str,
    versioned_names: set[str] | None,
) -> tuple[str, int]:
    blocks = re.split(r"(?m)(?=^\[\[package\]\]\s*$)", text)
    changed = 0
    patched: list[str] = []
    for block in blocks:
        if not block.startswith("[[package]]"):
            patched.append(block)
            continue
        has_source = re.search(r"(?m)^source\s*=", block) is not None
        name = re.search(r'(?m)^name\s*=\s*"([^"]+)"\s*$', block)
        old = re.search(r'(?m)^version\s*=\s*"([^"]+)"\s*$', block)
        follows_version = versioned_names is None or (
            name is not None and name.group(1) in versioned_names
        )
        if not has_source and follows_version and old and old.group(1) == old_version:
            block, count = re.subn(
                r'(?m)^(version\s*=\s*)"[^"]+"\s*$',
                rf'\g<1>"{new_version}"',
                block,
                count=1,
            )
            changed += count
        patched.append(block)
    return "".join(patched), changed


def patch_versions(repo: Path, new_version: str) -> None:
    if not um.SEMVER.fullmatch(new_version):
        raise um.HarnessError(f"invalid injected version: {new_version!r}")
    cargo_toml = repo / "Cargo.toml"
    original = cargo_toml.read_text(encoding="utf-8")
    old_match = re.search(r'(?m)^version\s*=\s*"([^"]+)"', original)
    old_version = old_match.group(1) if old_match else None
    patched, replaced = _replace_section_version(original, "workspace.package", new_version)
    if not replaced:
        raise um.HarnessError(f"Cargo.toml has no [workspace.package] version: {cargo_toml}")
    cargo_toml.write_text(patched, encoding="utf-8")

    lockfile = repo / "Cargo.lock"
    lock_text = lockfile.read_text(encoding="utf-8")
    if old_version:
        patched_lock, count = _patch_lockfile(
            lock_text, old_version, new_version, _workspace_versioned_packages(repo)
        )
        if count == 0:
            raise um.HarnessError(f"Cargo.lock has no local package at the workspace version {old_version}")
        lockfile.write_text(patched_lock, encoding="utf-8")

    for relative in ("packaging/macos/Packager.toml", "packaging/windows/Packager.toml"):
        path = repo / relative
        text = path.read_text(encoding="utf-8")
        patched_config, changed = _replace_first_top_level_version(text, new_version)
        if not changed:
            raise um.HarnessError(f"packaging config has no version: {path}")
        path.write_text(patched_config, encoding="utf-8")

    import tomllib

    workspace = tomllib.loads(cargo_toml.read_text(encoding="utf-8"))["workspace"]["package"]["version"]
    if workspace != new_version:
        raise um.HarnessError(f"Cargo.toml injected version is {workspace!r}, not {new_version!r}")
    for relative in ("packaging/macos/Packager.toml", "packaging/windows/Packager.toml"):
        config = tomllib.loads((repo / relative).read_text(encoding="utf-8"))
        if config.get("version") != new_version:
            raise um.HarnessError(f"{relative} injected version is {config.get('version')!r}")


def _build_env(work: Path) -> dict[str, str]:
    env = os.environ.copy()
    for name in (
        "CARGO_PACKAGER_SIGN_PRIVATE_KEY",
        "CARGO_PACKAGER_SIGN_PRIVATE_KEY_PASSWORD",
        "CARGO_BUILD_TARGET",
    ):
        env.pop(name, None)
    # Cargo and rustup resolve their homes from the inherited environment, not
    # from the app HOME we redirect below. Keep the real toolchain/cache homes
    # explicit so a disposable app-state HOME cannot hide the installed
    # toolchain. The workflow overrides CARGO_HOME with its RUNNER_TEMP cache.
    original_home = Path.home()
    env.setdefault("RUSTUP_HOME", str(original_home / ".rustup"))
    env.setdefault("CARGO_HOME", str(original_home / ".cargo"))
    home = work / "home"
    temporary = work / "tmp"
    for directory in (home, temporary):
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    env["HOME"] = str(home)
    env["CFFIXED_USER_HOME"] = str(home)
    env["TMPDIR"] = str(temporary)
    env["TMP"] = str(temporary)
    env["TEMP"] = str(temporary)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["XDG_DATA_HOME"] = str(home / ".local" / "share")
    env["XDG_STATE_HOME"] = str(home / ".local" / "state")
    return env


def run_packager(repo: Path, target_id: str, env: dict[str, str], log_path: Path) -> None:
    target = um.EXPECTED_TARGETS[target_id]
    if target["packaging"] == "macos":
        command = ["bash", str(repo / "scripts" / "release" / "package-macos.sh")]
    else:
        command = ["pwsh", "-NoProfile", "-File", str(repo / "scripts" / "release" / "package-windows.ps1")]
    log_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with log_path.open("xb") as log:
        result = subprocess.run(command, cwd=repo, env=env, stdout=log, stderr=subprocess.STDOUT)
    if result.returncode != 0:
        tail = log_path.read_text(encoding="utf-8", errors="replace")[-4000:]
        raise um.HarnessError(f"guarded packaging script failed for {target_id} (exit {result.returncode})\n{tail}")


def find_payload(repo: Path, target_id: str, version: str) -> Path:
    target = um.EXPECTED_TARGETS[target_id]
    stage = repo / "target" / "packager"
    if not stage.is_dir() or stage.is_symlink():
        raise um.HarnessError(f"missing packaging staging root: {stage}")
    attempts = [path for path in stage.glob(f"{target['packaging']}-*") if path.is_dir() and not path.is_symlink()]
    if len(attempts) != 1:
        raise um.HarnessError(f"expected exactly one {target['packaging']} packaging attempt, found {len(attempts)}")
    payload = attempts[0] / "out" / um.payload_name(target_id, version)
    if payload.is_symlink() or not payload.is_file():
        raise um.HarnessError(f"missing updater payload: {payload}")
    size = payload.stat().st_size
    if size == 0:
        raise um.HarnessError(f"updater payload is empty: {payload}")
    if size > 128 * 1024 * 1024:
        raise um.HarnessError(f"updater payload is above the configured 128 MiB trial ceiling: {payload}")
    return payload


def app_version_witness(repo: Path, target_id: str, version: str) -> str:
    target = um.EXPECTED_TARGETS[target_id]
    if target["packaging"] != "macos":
        return "not-read-by-this-harness"
    stage = repo / "target" / "packager"
    attempts = [path for path in stage.glob("macos-*") if path.is_dir() and not path.is_symlink()]
    plist = attempts[0] / "out" / "Alloto.app" / "Contents" / "Info.plist"
    if not plist.is_file():
        return "unavailable"
    import plistlib

    with plist.open("rb") as stream:
        info = plistlib.load(stream)
    for key in ("CFBundleShortVersionString", "CFBundleVersion"):
        value = info.get(key)
        if isinstance(value, str) and value:
            if value != version:
                raise um.HarnessError(f"{key} in the built app is {value!r}, expected {version!r}")
            return f"{key}={value}"
    return "unavailable"


def build_one(
    repo: Path,
    target_id: str,
    version: str,
    *,
    commit: str,
    destination: Path,
    work: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    source, source_digest = snapshot_source(repo, commit, destination)
    patch_versions(source, version)
    log_path = work / "logs" / f"{destination.name}-packaging.log"
    run_packager(source, target_id, env, log_path)
    payload = find_payload(source, target_id, version)
    witness = app_version_witness(source, target_id, version)
    return {
        "requested_ref": commit,
        "version": version,
        "source_sha256": source_digest,
        "payload": payload.name,
        "payload_path": str(payload),
        "payload_bytes": payload.stat().st_size,
        "payload_sha256": um.sha256_file(payload),
        "app_version_witness": witness,
        "packaging_log": str(log_path),
    }


def build_plan_only(matrix: dict[str, Any], target_id: str | None, root: Path, summary: Path | None) -> dict[str, Any]:
    plan = um.build_plan(matrix, target_id)
    um.write_json(root / "build-plan.json", plan, mode=0o600)
    um.append_summary(
        summary,
        f"### Two-version build plan: {target_id or 'all'}\n\n"
        f"- status: **{plan['status']}**\n"
        f"- old: `{plan['old']['version']}` at `{plan['old']['ref']}`\n"
        f"- new: `{plan['new']['version']}` at `{plan['new']['ref']}`\n"
        "- nothing was built, installed, launched, or upgraded by this plan\n\n",
    )
    return plan


def build_side(
    matrix: dict[str, Any],
    target_id: str,
    side: str,
    root: Path,
    summary: Path | None,
    *,
    repo: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Build one side of the pair on this job's fresh runner."""
    if side not in ("old", "new"):
        raise um.HarnessError(f"unknown build side: {side!r}")
    um.ensure_hosted()
    um.check_runner_target(target_id)
    require_clean_tree(repo)
    commit = git_commit(repo, matrix[side]["ref"])
    version = matrix[side]["version"]

    work = root / "workspace"
    work.mkdir(mode=0o700)
    env = _build_env(work)
    built = build_one(
        repo,
        target_id,
        version,
        commit=commit,
        destination=work / f"{side}-src",
        work=work,
        env=env,
    )

    result = {
        "schema": um.SCHEMA,
        "kind": um.BUILD_SIDE_EVIDENCE_KIND,
        "status": "built-not-installed",
        "target": target_id,
        "side": side,
        **built,
        "installed": False,
        "launched": False,
        "upgraded": False,
        "run_url": um.run_url_from_env(),
        "git_sha": os.environ.get("GITHUB_SHA"),
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "non_claims": [
            "The package was not installed, mounted, launched, or upgraded.",
            "This is one side of a two-version build; the other version is built on a separate fresh hosted runner.",
            "No startup version was observed; app_version_witness is a bundle/config witness only.",
            "No real client config, credential, keychain item, or production endpoint was read or written.",
            "Installed-upgrade matrix cells remain blocked until U/I/J (and #17 for undo) land.",
        ],
    }
    errors = um.validate_build_side_evidence(result, matrix)
    if errors:
        raise um.HarnessError(um.summary_of(errors))
    evidence_path = root / f"build-evidence-{target_id}-{side}.json"
    um.write_json(evidence_path, result, mode=0o600)
    sibling = "new" if side == "old" else "old"
    um.append_summary(
        summary,
        f"### Two-version build evidence: {target_id} ({side})\n\n"
        f"- status: **{result['status']}** (one side only; not an upgrade result)\n"
        f"- {side}: `{built['version']}` @ `{built['requested_ref']}`, payload `{built['payload']}`, "
        f"{built['payload_bytes']} bytes, sha256 `{built['payload_sha256']}`\n"
        f"- version witness: `{built['app_version_witness']}`\n"
        f"- pair: the `{sibling}` side is built on a separate fresh hosted runner; one side alone is not a "
        "completed two-version build\n"
        f"- evidence: `{evidence_path}`\n"
        "- not claimed: installed, launched, upgraded, rolled back, signed, notarized, uploaded, or published\n\n",
    )
    return result


def pair_build_evidence(
    old_side: dict[str, Any],
    new_side: dict[str, Any],
    matrix: dict[str, Any],
    target_id: str,
) -> dict[str, Any]:
    """Combine the two labeled side records into the paired evidence contract.

    This validates that each side is well formed and that the pair is genuinely
    distinct. It never installs or launches anything.
    """
    for side_evidence, expected_side in ((old_side, "old"), (new_side, "new")):
        if side_evidence.get("side") != expected_side:
            raise um.HarnessError(f"pairing requires the {expected_side} side record")
        errors = um.validate_build_side_evidence(side_evidence, matrix)
        if errors:
            raise um.HarnessError(um.summary_of(errors))
    if old_side.get("target") != target_id or new_side.get("target") != target_id:
        raise um.HarnessError("both side records must target the same target")
    for field in ("requested_ref", "version", "payload", "payload_sha256"):
        if old_side.get(field) == new_side.get(field):
            raise um.HarnessError(f"old and new {field} must differ")

    combined = {
        "schema": um.SCHEMA,
        "kind": um.BUILD_EVIDENCE_KIND,
        "status": "built-not-installed",
        "target": target_id,
        "old": {
            "requested_ref": old_side["requested_ref"],
            "version": old_side["version"],
            "payload": old_side["payload"],
            "payload_sha256": old_side["payload_sha256"],
            "payload_bytes": old_side["payload_bytes"],
        },
        "new": {
            "requested_ref": new_side["requested_ref"],
            "version": new_side["version"],
            "payload": new_side["payload"],
            "payload_sha256": new_side["payload_sha256"],
            "payload_bytes": new_side["payload_bytes"],
        },
        "distinct_versions": old_side["version"] != new_side["version"],
        "installed": False,
        "launched": False,
        "upgraded": False,
        "non_claims": [
            "The package was not installed, mounted, launched, or upgraded.",
            "No startup version was observed; app_version_witness is a bundle/config witness only.",
            "No real client config, credential, keychain item, or production endpoint was read or written.",
            "Installed-upgrade matrix cells remain blocked until U/I/J (and #17 for undo) land.",
        ],
    }
    errors = um.validate_build_evidence(combined, matrix)
    if errors:
        raise um.HarnessError(um.summary_of(errors))
    return combined


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--matrix", type=Path, default=DEFAULT_MATRIX)
    parser.add_argument("--target", required=True, choices=tuple(um.EXPECTED_TARGETS))
    parser.add_argument("--root", required=True)
    parser.add_argument("--side", choices=("old", "new"), help="build only this side; required unless --plan-only")
    parser.add_argument("--github-summary", type=Path)
    parser.add_argument("--plan-only", action="store_true")
    parser.add_argument("--local", action="store_true", help="only valid with --plan-only; never acceptance evidence")
    args = parser.parse_args(argv)
    try:
        matrix = um._load_valid_matrix(args.matrix)
        if args.plan_only:
            local = args.local or os.environ.get("GITHUB_ACTIONS") != "true"
            root = um.check_root(args.root, local=local, create=True)
            build_plan_only(matrix, args.target, root, args.github_summary)
            return 0
        if args.local:
            raise um.HarnessError("--local is only valid with --plan-only")
        if not args.side:
            raise um.HarnessError("--side old|new is required; each side must run on its own fresh hosted runner")
        root = um.check_root(args.root, local=False, create=True)
        build_side(matrix, args.target, args.side, root, args.github_summary)
        return 0
    except um.HarnessError as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
