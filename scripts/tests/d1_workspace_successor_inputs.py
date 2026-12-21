#!/usr/bin/env python3
"""Fail-closed successor workspace input pin after the reviewed #17 merge.

This is a narrow successor to the #69 workspace input trial.  It verifies the
exact bytes of the fixed root ``Cargo.toml``, the successor ``Cargo.lock`` and
the fixed ``Cargo.toml`` under ``crates/alloto-core``,
``crates/alloto-credentials`` and ``crates/alloto-desktop`` at merge
``bb9962a18f78cb2f6d403462999df0e8fd1e878cbc613dd68ae4a697f6e5c02f``
(tree ``6dc9ba18ac33e875be419598b9a3e841c5799ade9d41b9244dba97f7e695acd3``).
The exact pin manifest is itself SHA-256 pinned before it is parsed.

The lock is accepted only when it reuses the reviewed #42 ledger proof: the
638 registry records and 18 Git records must be unchanged, the three workspace
package identities must be the reviewed three, and the only allowed workspace
edge delta is ``tempfile`` and ``toml_edit 0.22.27`` for ``alloto-core`` plus
``serde_json`` for ``alloto-desktop``.  The
verifier reconstructs the #42 ledger by rolling back exactly those reviewed
edges and requires the result to match the pinned #42 ledger digest.  Any other
record, count, identity or edge change fails closed.

The pinned #42 inventory module is read only when verification needs it, with
``O_NOFOLLOW | O_NONBLOCK``, ordinary-file descriptor checks before and after a
bounded read, and it is executed only after its exact SHA-256 matches.  The
old #75 registry and #78 Git planner modules are loaded only after the
successor proof passes, and only the reconstructed historical ledger is fed to
their planning seams.  The CLI argument guard runs first, so an unexpected
argument reads nothing.  The five fixed inputs are opened the same way.
Nothing is fetched, built or retained, no candidate input is accepted, and the
report contains fixed relative identifiers only.  The commit and tree are provenance labels from the
pinned manifest; this verifier does not rehash Git objects and does not prove
the rest of the source tree, dependency resolution, a cold offline build or
concurrent-writer safety.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

EXIT_OK = 0
EXIT_FAILED = 1

MAX_INPUT_BYTES = 1_048_576
MAX_MANIFEST_BYTES = 64 * 1024
MAX_REPORT_BYTES = 32 * 1024
READ_CHUNK = 65_536

CHECK = "d1-workspace-successor-inputs"

# The reviewed #42 inventory module is checked before it is compiled/executed,
# so its parser, scoper and ledger digest helpers are reused at exact bytes.
INVENTORY_MODULE_SHA256 = (
    "99989af0d35ad862986a2c65dfa66308ea9258125f599c18cde5ec25bfc6dc7f"
)
INVENTORY_MODULE_PATH = HERE / "d1_dependency_inputs.py"
MANIFEST_PATH = HERE / "d1_workspace_successor_inputs_manifest.json"
PIN_MANIFEST_SHA256 = "d592116dc5b2697cf70bb8073a82cf2aa4c1f4819b61112cb03af52faec8344f"

# Fixed planner modules.  They are loaded only after the successor proof passes
# and are fed the reconstructed historical #42 ledger; no planner location,
# ledger body or record set is accepted from a caller.
PLANNER_PATHS = {
    "d1_registry_intake": HERE / "d1_registry_intake.py",
    "d1_git_source_intake": HERE / "d1_git_source_intake.py",
}

# Fixed relative identifiers, in report order.  The lock digest is also
# recorded in the manifest; both must agree.
INPUT_IDS = (
    "Cargo.toml",
    "Cargo.lock",
    "crates/alloto-core/Cargo.toml",
    "crates/alloto-credentials/Cargo.toml",
    "crates/alloto-desktop/Cargo.toml",
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")

PROVED = (
    "exact bytes of the five pinned workspace inputs; the 638 registry and 18 "
    "Git records and three workspace packages unchanged from #42; exactly the "
    "reviewed three workspace dependency edges"
)
UNPROVED = (
    "rest of the source tree; independent rehash of the provenance commit and "
    "tree; cold offline resolution/build; concurrent-writer (TOCTOU) safety"
)


class SuccessorInputRejected(RuntimeError):
    """A successor input, pin or unchanged-record proof failed."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise SuccessorInputRejected(message)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strict_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate manifest key: {key}")
        result[key] = value
    return result


def _read_regular(path: Path, label: str, max_bytes: int) -> bytes:
    try:
        before = os.lstat(path)
    except OSError:
        raise SuccessorInputRejected(f"missing {label}") from None
    if stat.S_ISLNK(before.st_mode) or not stat.S_ISREG(before.st_mode):
        raise SuccessorInputRejected(f"not an ordinary file: {label}")
    if before.st_size > max_bytes:
        raise SuccessorInputRejected(f"{label} is too large")

    nofollow = getattr(os, "O_NOFOLLOW", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    if not nofollow or not nonblock:
        raise SuccessorInputRejected(f"safe open flags unavailable: {label}")
    try:
        fd = os.open(path, os.O_RDONLY | nofollow | nonblock)
    except OSError:
        raise SuccessorInputRejected(f"unreadable {label}") from None

    def check_opened(total: int = 0) -> None:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            raise SuccessorInputRejected(f"not an ordinary file: {label}")
        if total > max_bytes or opened.st_size > max_bytes:
            raise SuccessorInputRejected(f"{label} is too large")
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            raise SuccessorInputRejected(f"{label} changed while opening")

    try:
        check_opened()
        blocks: list[bytes] = []
        total = 0
        while total <= max_bytes:
            block = os.read(fd, min(READ_CHUNK, max_bytes + 1 - total))
            if not block:
                break
            blocks.append(block)
            total += len(block)
        check_opened(total)
    finally:
        os.close(fd)

    return b"".join(blocks)


def load_verified_module(name: str, path: Path, expected_sha256: str):
    """Load a fixed module only after a bounded, no-follow read and exact hash.

    ``_read_regular`` checks the descriptor's type, size and identity before
    reading.  The SHA-256 is checked over the bounded bytes before execution.
    """
    data = _read_regular(path, path.name, MAX_INPUT_BYTES)
    require(
        sha256_bytes(data) == expected_sha256,
        f"pinned module bytes changed: {path.name}",
    )
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    exec(compile(data, str(path), "exec"), module.__dict__)
    return module


_inventory_module = None
_planner_modules: dict[str, object] = {}


def load_inventory():
    """Load the pinned #42 inventory on first use, never at import time."""
    global _inventory_module
    if _inventory_module is None:
        _inventory_module = load_verified_module(
            "d1_dependency_inputs",
            INVENTORY_MODULE_PATH,
            INVENTORY_MODULE_SHA256,
        )
    return _inventory_module


def load_planner(name: str):
    """Load one fixed planner module on first use, never at import time."""
    path = PLANNER_PATHS[name]
    module = _planner_modules.get(name)
    if module is None:
        data = _read_regular(path, path.name, MAX_INPUT_BYTES)
        module = types.ModuleType(name)
        module.__file__ = str(path)
        module.__package__ = ""
        sys.modules[name] = module
        exec(compile(data, str(path), "exec"), module.__dict__)
        _planner_modules[name] = module
    return module


def _relative_parts(relative: str) -> list[str]:
    parts = relative.split("/")
    if relative.startswith("/") or any(part in ("", ".", "..") for part in parts):
        raise SuccessorInputRejected("workspace input identifier is not fixed-relative")
    return parts


def _require_root(root: Path) -> None:
    try:
        info = os.lstat(root)
    except OSError:
        raise SuccessorInputRejected("repository root is missing") from None
    if not stat.S_ISDIR(info.st_mode):
        raise SuccessorInputRejected("repository root is not an ordinary directory")


def _require_directories(root: Path) -> None:
    parents = sorted(
        parent
        for relative in INPUT_IDS
        if (parent := "/".join(_relative_parts(relative)[:-1]))
    )
    for relative in parents:
        path = root
        parts = _relative_parts(relative)
        for index, part in enumerate(parts, 1):
            path = path / part
            try:
                info = os.lstat(path)
            except OSError:
                raise SuccessorInputRejected(
                    f"missing directory: {'/'.join(parts[:index])}"
                ) from None
            if not stat.S_ISDIR(info.st_mode):
                raise SuccessorInputRejected(
                    f"not an ordinary directory: {'/'.join(parts[:index])}"
                )


def _require_exact_keys(mapping: dict, expected: tuple[str, ...], label: str) -> None:
    require(isinstance(mapping, dict), f"{label} is not an object")
    require(set(mapping) == set(expected), f"{label} keys changed")


def _require_digest(value, pattern: re.Pattern, label: str) -> None:
    require(
        isinstance(value, str) and pattern.match(value),
        f"{label} is not a reviewed digest",
    )


def _require_counts(value, label: str) -> None:
    _require_exact_keys(value, ("packages", "registry", "git", "workspace"), label)
    for key, count in value.items():
        require(
            type(count) is int and count > 0,
            f"{label} {key} is not a positive integer",
        )


def validate_manifest(document: dict) -> dict:
    """Validate one manifest, loading the pinned inventory after its shape is fixed."""
    require(isinstance(document, dict), "manifest is not an object")
    require(
        set(document) == {"schema", "check", "historical", "successor"},
        "manifest keys changed",
    )
    require(
        type(document["schema"]) is int and document["schema"] == 1,
        "manifest schema is not reviewed",
    )
    require(document["check"] == CHECK, "manifest check is not reviewed")

    historical = document["historical"]
    successor = document["successor"]
    _require_exact_keys(
        historical,
        ("lock_sha256", "ledger_sha256", "registry_git_records_sha256", "counts"),
        "historical proof",
    )
    _require_exact_keys(
        successor,
        (
            "commit",
            "tree",
            "lock_sha256",
            "counts",
            "workspace_packages",
            "reviewed_edges",
            "inputs",
        ),
        "successor pin",
    )

    _require_digest(historical["lock_sha256"], _HEX64, "historical lock")
    _require_digest(historical["ledger_sha256"], _HEX64, "historical ledger")
    _require_digest(
        historical["registry_git_records_sha256"],
        _HEX64,
        "historical registry/Git records",
    )
    _require_counts(historical["counts"], "historical counts")
    inventory = load_inventory()
    require(
        historical["lock_sha256"] == inventory.REVIEWED_LOCK_SHA256,
        "historical lock does not reuse the #42 pin",
    )
    require(
        historical["ledger_sha256"] == inventory.REVIEWED_LEDGER_SHA256,
        "historical ledger does not reuse the #42 proof",
    )
    require(
        historical["counts"] == inventory.REVIEWED_COUNTS,
        "historical counts do not reuse the #42 proof",
    )

    _require_digest(successor["commit"], _HEX64, "successor commit")
    _require_digest(successor["tree"], _HEX64, "successor tree")
    _require_digest(successor["lock_sha256"], _HEX64, "successor lock")
    _require_counts(successor["counts"], "successor counts")
    require(
        successor["counts"] == historical["counts"],
        "successor counts change the unchanged #42 set",
    )

    packages = successor["workspace_packages"]
    require(isinstance(packages, list) and packages, "workspace packages are missing")
    identities: list[tuple[str, str]] = []
    for entry in packages:
        _require_exact_keys(entry, ("name", "version"), "workspace package")
        require(
            isinstance(entry["name"], str) and entry["name"],
            "workspace package name is missing",
        )
        require(
            isinstance(entry["version"], str) and entry["version"],
            "workspace package version is missing",
        )
        identities.append((entry["name"], entry["version"]))
    require(
        len(set(identities)) == len(identities),
        "workspace packages repeat an identity",
    )
    require(
        sorted(identities) == sorted(inventory.WORKSPACE_PACKAGES),
        "workspace package set is not the reviewed three",
    )

    edges = successor["reviewed_edges"]
    require(isinstance(edges, dict), "reviewed edges are not an object")
    require(
        set(edges) <= {name for name, _ in inventory.WORKSPACE_PACKAGES},
        "reviewed edges name an unknown workspace package",
    )
    for name, additions in edges.items():
        require(
            isinstance(additions, list) and additions,
            f"reviewed edges are empty: {name}",
        )
        require(
            all(isinstance(item, str) and item for item in additions),
            f"reviewed edge is not an identifier: {name}",
        )
        require(
            len(set(additions)) == len(additions),
            f"reviewed edge repeats: {name}",
        )
        require(
            additions == sorted(additions),
            f"reviewed edges are not sorted: {name}",
        )

    inputs = successor["inputs"]
    _require_exact_keys(inputs, INPUT_IDS, "successor inputs")
    for relative in INPUT_IDS:
        _require_digest(inputs[relative], _HEX64, f"successor input {relative}")
    require(
        inputs["Cargo.lock"] == successor["lock_sha256"],
        "successor lock digest is inconsistent",
    )
    return document


def load_manifest(path: Path | None = None) -> dict:
    """Read the fixed manifest, check its pinned bytes, then validate it."""
    if path is None:
        path = MANIFEST_PATH
    data = _read_regular(path, path.name, MAX_MANIFEST_BYTES)
    require(
        sha256_bytes(data) == PIN_MANIFEST_SHA256,
        "pin manifest bytes changed",
    )
    try:
        document = json.loads(data.decode("utf-8"), object_pairs_hook=_strict_object)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SuccessorInputRejected("pin manifest is not strict JSON") from None
    return validate_manifest(document)


def _records_digest(entries: list[dict]) -> str:
    return sha256_bytes(
        load_inventory().canonical_ledger_bytes({"records": entries})
    )


def verify_document(root: Path, document: dict) -> dict:
    """Verify the fixed inputs and unchanged #42 record proof under ``root``."""
    report, _ = _verify_document(root, document)
    return report


def _verify_document(root: Path, document: dict) -> tuple[dict, dict]:
    """Return the bounded report and the reconstructed historical #42 ledger."""
    manifest = validate_manifest(document)
    inventory = load_inventory()
    _require_root(root)
    _require_directories(root)

    inputs = []
    contents = {}
    for relative in INPUT_IDS:
        data = _read_regular(root / relative, relative, MAX_INPUT_BYTES)
        digest = sha256_bytes(data)
        require(
            digest == manifest["successor"]["inputs"][relative],
            f"workspace input bytes changed: {relative}",
        )
        inputs.append({"id": relative, "sha256": digest, "bytes": len(data)})
        contents[relative] = data

    try:
        text = contents["Cargo.lock"].decode("utf-8")
    except UnicodeDecodeError:
        raise SuccessorInputRejected("Cargo.lock is not UTF-8") from None
    try:
        _, packages = inventory.parse_lock_document(text)
        entries = [inventory._scope_package(entry) for entry in packages]
    except inventory.LedgerRejected:
        raise SuccessorInputRejected(
            "Cargo.lock is not a reviewed dependency ledger"
        ) from None

    identities = set()
    for entry in entries:
        identity = (entry["name"], entry["version"], entry["source"])
        require(
            identity not in identities,
            "Cargo.lock repeats a package identity",
        )
        identities.add(identity)
    entries.sort(
        key=lambda entry: (
            entry["name"],
            entry["version"],
            entry["source"] or "",
            entry["checksum"] or "",
            entry["commit"] or "",
        )
    )

    counts = {
        "packages": len(entries),
        "registry": sum(entry["kind"] == "registry" for entry in entries),
        "git": sum(entry["kind"] == "git" for entry in entries),
        "workspace": sum(entry["kind"] == "workspace" for entry in entries),
    }
    require(
        counts == manifest["successor"]["counts"],
        "successor Cargo.lock counts changed",
    )

    records = [entry for entry in entries if entry["kind"] in ("registry", "git")]
    require(
        _records_digest(records)
        == manifest["historical"]["registry_git_records_sha256"],
        "registry/Git records changed from the #42 ledger",
    )

    workspace = [entry for entry in entries if entry["kind"] == "workspace"]
    require(
        sorted((entry["name"], entry["version"]) for entry in workspace)
        == sorted(
            (entry["name"], entry["version"])
            for entry in manifest["successor"]["workspace_packages"]
        ),
        "workspace package set changed",
    )

    reviewed = {
        name: tuple(additions)
        for name, additions in manifest["successor"]["reviewed_edges"].items()
    }
    rolled = []
    for entry in entries:
        changed = dict(entry)
        if entry["kind"] == "workspace":
            dependencies = entry["dependencies"]
            require(
                len(set(dependencies)) == len(dependencies),
                f"workspace package repeats a dependency: {entry['name']}",
            )
            additions = reviewed.get(entry["name"], ())
            for addition in additions:
                require(
                    dependencies.count(addition) == 1,
                    f"missing reviewed workspace edge: {addition}",
                )
            removed = set(additions)
            changed["dependencies"] = [
                dependency for dependency in dependencies if dependency not in removed
            ]
        rolled.append(changed)

    historical = {
        "schema": 1,
        "lock_sha256": manifest["historical"]["lock_sha256"],
        "ledger_sha256": manifest["historical"]["ledger_sha256"],
        "origins": {
            "registry": [inventory.REGISTRY_ORIGIN],
            "git": [
                {
                    "url": inventory.GIT_ORIGIN_URL,
                    "rev": inventory.GIT_ORIGIN_REV,
                }
            ],
            "workspace": [
                {"name": name, "version": version}
                for name, version in sorted(inventory.WORKSPACE_PACKAGES)
            ],
        },
        "counts": manifest["historical"]["counts"],
        "packages": rolled,
    }
    require(
        inventory.ledger_digest(historical) == manifest["historical"]["ledger_sha256"],
        "workspace edge changes are not the reviewed #42 delta",
    )

    report = {
        "schema": 1,
        "check": CHECK,
        "status": "ok",
        "source": {
            "commit": manifest["successor"]["commit"],
            "tree": manifest["successor"]["tree"],
        },
        "inputs": inputs,
        "counts": counts,
        "workspace_packages": [
            {"name": entry["name"], "version": entry["version"]} for entry in workspace
        ],
        "reviewed_edges": {
            name: list(additions) for name, additions in sorted(reviewed.items())
        },
        "historical": {
            "lock_sha256": manifest["historical"]["lock_sha256"],
            "ledger_sha256": manifest["historical"]["ledger_sha256"],
            "registry_git_records_sha256": manifest["historical"][
                "registry_git_records_sha256"
            ],
        },
        "proved": PROVED,
        "unproved": UNPROVED,
    }
    return report, historical


def verify_successor_inputs(root: Path = REPO_ROOT) -> dict:
    """Verify only the fixed successor inputs under ``root``."""
    return verify_document(root, load_manifest())


def verified_historical_ledger(root: Path = REPO_ROOT) -> dict:
    """Return the exact historical #42 ledger proved by the successor inputs.

    The ledger is reconstructed only after the fixed successor input set,
    reviewed workspace edge delta and unchanged registry/Git record digest all
    pass.  It is therefore the same body the #75 and #78 planners accept as
    their reviewed baseline, without reading a candidate lock.
    """
    _, historical = _verify_document(root, load_manifest())
    return historical


def verify_external_plans(root: Path = REPO_ROOT) -> dict:
    """Feed the verified successor externals through the existing planners.

    The fixed #75 and #78 planner modules are loaded only after the successor
    proof has passed, and each receives the reconstructed historical #42
    ledger.  No caller-supplied ledger, record set or planner path is used.
    """
    report, historical = _verify_document(root, load_manifest())
    registry = load_planner("d1_registry_intake")
    git = load_planner("d1_git_source_intake")
    artifacts = registry.plan_registry_artifacts_from_historical_ledger(historical)
    packages = git.plan_git_packages_from_historical_ledger(historical)
    return {
        "schema": 1,
        "check": "d1-workspace-successor-external-plans",
        "status": "ok",
        "source": report["source"],
        "historical": report["historical"],
        "registry_artifacts": artifacts,
        "git_packages": packages,
        "registry_set_sha256": registry.artifacts_digest(artifacts),
        "git_set_sha256": git.git_packages_digest(packages),
        "proved": (
            "the exact 638 registry artifacts and 18 Git package identities "
            "from the unchanged #42 records, planned through the existing "
            "#75 and #78 paths"
        ),
        "unproved": UNPROVED,
    }


def main(argv: list[str] | None = None) -> int:
    """Verify the fixed real tree and print a bounded fixed-identifier report."""
    if argv:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "check": CHECK,
                    "status": "failed",
                    "reason": "unexpected arguments",
                },
                sort_keys=True,
            )
        )
        return EXIT_FAILED
    try:
        report = verify_successor_inputs(REPO_ROOT)
    except SuccessorInputRejected as exc:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "check": CHECK,
                    "status": "failed",
                    "reason": str(exc),
                },
                sort_keys=True,
            )
        )
        return EXIT_FAILED
    payload = json.dumps(report, sort_keys=True)
    if len(payload.encode("utf-8")) > MAX_REPORT_BYTES:
        print(
            json.dumps(
                {
                    "schema": 1,
                    "check": CHECK,
                    "status": "failed",
                    "reason": "report is too large",
                },
                sort_keys=True,
            )
        )
        return EXIT_FAILED
    print(payload)
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
