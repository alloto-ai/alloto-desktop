"""Synthetic tests for the successor workspace input pin.

These tests never fetch, build, run Cargo, dispatch a workflow or modify the
repository.  The accept cases read the exact real files; reject cases use
temporary files, modified pins or mocked descriptors so the real tree stays
untouched.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]

REVIEWED_COMMIT = "bb9962a18f78cb2f6d403462999df0e8fd1e878cbc613dd68ae4a697f6e5c02f"
REVIEWED_TREE = "6dc9ba18ac33e875be419598b9a3e841c5799ade9d41b9244dba97f7e695acd3"
REVIEWED_LOCK_SHA256 = (
    "bd65dc80f5a711f1ce96d48f14ec7c9a08cb2c32127b7ac22b668a6391614edd"
)
HISTORICAL_LOCK_SHA256 = (
    "4773def655a0a67b3dd2ef7e14b1f54540ea3d027ea43f1492ee4e4859f3574f"
)
HISTORICAL_LEDGER_SHA256 = (
    "4800c3824a1c0eb1afe39827f0d35a63ad14dcc641d44b5b8989f7b3514cd482"
)
HISTORICAL_RECORDS_SHA256 = (
    "39f83d91d53aae9705ae8355a531d0322e15074c5c731a39ddfa77c92512c8e4"
)
REVIEWED_INPUTS = {
    "Cargo.toml": ("a94a2810abaa6768b684cd43977a3635b7b896325afda1e6b6608dfac006295d"),
    "Cargo.lock": REVIEWED_LOCK_SHA256,
    "crates/alloto-core/Cargo.toml": (
        "b64e794e313c39a60b99b3488ac6d0699dd9828523dc3a84bed467786e07b05d"
    ),
    "crates/alloto-credentials/Cargo.toml": (
        "3ee8f16d4dd2994575545b073ed28e148d822a308b618b9f3bd002b1e63fb1e5"
    ),
    "crates/alloto-desktop/Cargo.toml": (
        "f04816f973a6b4d34e0775c60f6096ae76699da39a93ec14f825aa92ee8c88d9"
    ),
}
REVIEWED_EDGES = {
    "alloto-core": ["tempfile", "toml_edit 0.22.27"],
    "alloto-desktop": ["serde_json"],
}
REVIEWED_COUNTS = {"packages": 659, "registry": 638, "git": 18, "workspace": 3}
HISTORICAL_REGISTRY_SET_SHA256 = (
    "eb7114039ce94ee2b2dedaa633ff3f978fa82c33406b48e6d32cc632f5288b7d"
)
HISTORICAL_GIT_SET_SHA256 = (
    "663940a8e63662d5f97dad681c2aa3e0b8771fa56bb99c8835ddc5194246fa75"
)


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


intake = load_module(
    "d1_workspace_successor_inputs",
    HERE / "d1_workspace_successor_inputs.py",
)

INPUT_IDS = list(intake.INPUT_IDS)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def snapshot(paths: list[Path]) -> dict[str, tuple]:
    result = {}
    for path in paths:
        info = os.lstat(path)
        result[str(path)] = (info.st_dev, info.st_ino, info.st_mtime_ns)
    return result


def copy_real_inputs(destination: Path) -> None:
    for relative in INPUT_IDS:
        target = destination / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO_ROOT / relative, target)


def split_lock(text: str) -> tuple[str, list[str]]:
    parts = text.split("[[package]]")
    return parts[0], parts[1:]


def join_lock(header: str, blocks: list[str]) -> bytes:
    return ("[[package]]".join([header, *blocks])).encode("utf-8")


def block_index(blocks: list[str], name: str, version: str) -> int:
    for index, block in enumerate(blocks):
        if f'name = "{name}"' in block and f'version = "{version}"' in block:
            return index
    raise AssertionError(f"missing lock block: {name} {version}")


def edit_lock(
    old: bytes,
    name: str,
    version: str,
    transform,
) -> bytes:
    header, blocks = split_lock(old.decode("utf-8"))
    index = block_index(blocks, name, version)
    blocks[index] = transform(blocks[index])
    return join_lock(header, blocks)


def with_lock_pin(document: dict, lock_bytes: bytes) -> dict:
    digest = sha256(lock_bytes)
    document["successor"]["lock_sha256"] = digest
    document["successor"]["inputs"]["Cargo.lock"] = digest
    return document


class SuccessorInputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def document(self) -> dict:
        return copy.deepcopy(intake.load_manifest())

    def write_inputs(self, lock_bytes: bytes | None = None) -> None:
        if self.root.exists():
            shutil.rmtree(self.root)
        self.root.mkdir()
        copy_real_inputs(self.root)
        if lock_bytes is not None:
            (self.root / "Cargo.lock").write_bytes(lock_bytes)

    def assert_rejected(self, expected: str, document: dict | None = None) -> None:
        with self.assertRaises(intake.SuccessorInputRejected) as caught:
            intake.verify_document(
                self.root, self.document() if document is None else document
            )
        self.assertIn(expected, str(caught.exception))

    def test_reviewed_manifest_pins_the_exact_successor_target(self):
        manifest = intake.load_manifest()
        self.assertEqual(
            sha256(intake.MANIFEST_PATH.read_bytes()),
            intake.PIN_MANIFEST_SHA256,
        )
        self.assertEqual(manifest["successor"]["commit"], REVIEWED_COMMIT)
        self.assertEqual(manifest["successor"]["tree"], REVIEWED_TREE)
        self.assertEqual(manifest["successor"]["lock_sha256"], REVIEWED_LOCK_SHA256)
        self.assertEqual(manifest["successor"]["inputs"], REVIEWED_INPUTS)
        self.assertEqual(manifest["successor"]["reviewed_edges"], REVIEWED_EDGES)
        self.assertEqual(manifest["successor"]["counts"], REVIEWED_COUNTS)
        self.assertEqual(manifest["historical"]["lock_sha256"], HISTORICAL_LOCK_SHA256)
        self.assertEqual(
            manifest["historical"]["ledger_sha256"], HISTORICAL_LEDGER_SHA256
        )
        self.assertEqual(
            manifest["historical"]["registry_git_records_sha256"],
            HISTORICAL_RECORDS_SHA256,
        )
        self.assertEqual(manifest["historical"]["counts"], REVIEWED_COUNTS)

    def test_manifest_reuses_the_42_ledger_constants(self):
        dependency_inputs = intake.load_inventory()
        self.assertEqual(
            intake.load_manifest()["historical"]["ledger_sha256"],
            dependency_inputs.REVIEWED_LEDGER_SHA256,
        )
        self.assertEqual(
            intake.load_manifest()["historical"]["lock_sha256"],
            dependency_inputs.REVIEWED_LOCK_SHA256,
        )
        self.assertEqual(
            intake.load_manifest()["historical"]["counts"],
            dependency_inputs.REVIEWED_COUNTS,
        )
        self.assertNotEqual(
            intake.load_manifest()["successor"]["lock_sha256"],
            dependency_inputs.REVIEWED_LOCK_SHA256,
        )

    def test_changed_manifest_bytes_are_rejected(self):
        path = self.root / "manifest.json"
        path.write_bytes(intake.MANIFEST_PATH.read_bytes() + b"\n")
        with self.assertRaises(intake.SuccessorInputRejected) as caught:
            intake.load_manifest(path)
        self.assertIn("manifest bytes changed", str(caught.exception))

    def test_duplicate_manifest_keys_are_rejected(self):
        raw = intake.MANIFEST_PATH.read_text(encoding="utf-8")
        mutated = raw.replace(
            '{\n  "schema": 1,', '{\n  "schema": 1,\n  "schema": 1,', 1
        )
        path = self.root / "manifest.json"
        path.write_text(mutated, encoding="utf-8")
        with mock.patch.object(intake, "PIN_MANIFEST_SHA256", sha256(mutated.encode())):
            with self.assertRaises(intake.SuccessorInputRejected) as caught:
                intake.load_manifest(path)
        self.assertIn("duplicate manifest key", str(caught.exception))

    def test_manifest_rejects_wrong_schema_and_unknown_keys(self):
        for schema in (2, True, 1.0, "1"):
            document = self.document()
            document["schema"] = schema
            with self.subTest(schema=schema):
                with self.assertRaises(intake.SuccessorInputRejected):
                    intake.validate_manifest(document)

        document = self.document()
        document["extra"] = True
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

        document = self.document()
        del document["historical"]
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

    def test_manifest_rejects_wrong_counts_and_input_set(self):
        document = self.document()
        document["successor"]["counts"]["registry"] = 637
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

        document = self.document()
        del document["successor"]["inputs"]["Cargo.toml"]
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

        document = self.document()
        document["successor"]["inputs"]["extra.toml"] = "0" * 64
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

    def test_manifest_rejects_wrong_historical_proof(self):
        document = self.document()
        document["historical"]["ledger_sha256"] = "0" * 64
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

        document = self.document()
        document["historical"]["lock_sha256"] = "0" * 64
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

        document = self.document()
        document["historical"]["counts"]["git"] = 17
        with self.assertRaises(intake.SuccessorInputRejected):
            intake.validate_manifest(document)

    def test_manifest_rejects_non_hex_anchors(self):
        for key in ("commit", "tree", "lock_sha256"):
            document = self.document()
            document["successor"][key] = "not-a-digest"
            with self.subTest(key=key):
                with self.assertRaises(intake.SuccessorInputRejected):
                    intake.validate_manifest(document)

    def test_real_inputs_accept_and_stay_read_only(self):
        watched = [REPO_ROOT / relative for relative in INPUT_IDS]
        watched.append(REPO_ROOT / "crates/alloto-core")
        before = snapshot(watched)

        report = intake.verify_successor_inputs(intake.REPO_ROOT)

        self.assertEqual(report["status"], "ok")
        self.assertEqual(report["source"]["commit"], REVIEWED_COMMIT)
        self.assertEqual(report["source"]["tree"], REVIEWED_TREE)
        self.assertEqual([entry["id"] for entry in report["inputs"]], INPUT_IDS)
        self.assertEqual(
            {entry["id"]: entry["sha256"] for entry in report["inputs"]},
            REVIEWED_INPUTS,
        )
        self.assertEqual(report["counts"], REVIEWED_COUNTS)
        self.assertEqual(report["reviewed_edges"], REVIEWED_EDGES)
        self.assertEqual(snapshot(watched), before)

    def test_legacy_module_loader_rejects_symlink_before_exec(self):
        link = self.root / "d1_dependency_inputs.py"
        os.symlink(HERE / "d1_dependency_inputs.py", link)
        with self.assertRaises(intake.SuccessorInputRejected) as caught:
            intake.load_verified_module(
                "d1_dependency_inputs_symlink",
                link,
                intake.INVENTORY_MODULE_SHA256,
            )
        self.assertIn("not an ordinary file", str(caught.exception))

    def test_legacy_module_loader_rejects_oversize_before_hash_or_exec(self):
        body = b"x = 1\n" + b"# padding\n" * (intake.MAX_INPUT_BYTES // 10 + 2)
        self.assertGreater(len(body), intake.MAX_INPUT_BYTES)
        path = self.root / "oversize_module.py"
        path.write_bytes(body)
        with self.assertRaises(intake.SuccessorInputRejected) as caught:
            intake.load_verified_module(
                "d1_dependency_inputs_oversize",
                path,
                sha256(body),
            )
        self.assertIn("too large", str(caught.exception))

    def test_legacy_module_loader_rejects_invalid_descriptor_without_reading(self):
        path = self.root / "inventory.py"
        before = dict(st_mode=stat.S_IFREG, st_dev=1, st_ino=2, st_size=8)
        cases = (
            ({"st_mode": stat.S_IFIFO}, "not an ordinary file"),
            ({"st_ino": 3}, "changed while opening"),
            ({"st_dev": 4}, "changed while opening"),
            ({"st_size": intake.MAX_INPUT_BYTES + 1}, "too large"),
        )
        for change, reason in cases:
            with self.subTest(change=change):
                system = mock.Mock(
                    spec=os,
                    O_RDONLY=os.O_RDONLY,
                    O_NOFOLLOW=os.O_NOFOLLOW,
                    O_NONBLOCK=os.O_NONBLOCK,
                )
                system.lstat.return_value = SimpleNamespace(**before)
                system.open.return_value = 42
                system.fstat.return_value = SimpleNamespace(**(before | change))
                system.read.return_value = b""
                with mock.patch.object(intake, "os", system):
                    with self.assertRaisesRegex(intake.SuccessorInputRejected, reason):
                        intake.load_verified_module("unused_inventory", path, "0" * 64)
                system.read.assert_not_called()
                system.open.assert_called_once_with(
                    path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                )
                system.fstat.assert_called_once_with(42)
                system.close.assert_called_once_with(42)

    def test_legacy_module_loader_requires_safe_open_flags(self):
        path = self.root / "inventory.py"
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_dev=1, st_ino=2, st_size=8)
        for flag in ("O_NOFOLLOW", "O_NONBLOCK"):
            with self.subTest(flag=flag):
                system = mock.Mock(
                    spec=os,
                    O_RDONLY=os.O_RDONLY,
                    O_NOFOLLOW=os.O_NOFOLLOW,
                    O_NONBLOCK=os.O_NONBLOCK,
                )
                delattr(system, flag)
                system.lstat.return_value = system.fstat.return_value = info
                system.read.return_value = b""
                with mock.patch.object(intake, "os", system):
                    with self.assertRaisesRegex(
                        intake.SuccessorInputRejected, "safe open"
                    ):
                        intake.load_verified_module("unused_inventory", path, "0" * 64)
                system.open.assert_not_called()
                system.read.assert_not_called()

    def test_import_and_argument_guard_do_not_load_legacy_module(self):
        fresh = load_module(
            "d1_workspace_successor_inputs_lazy",
            HERE / "d1_workspace_successor_inputs.py",
        )
        self.assertIsNone(fresh._inventory_module)
        with mock.patch.object(
            fresh, "load_verified_module", side_effect=AssertionError("module read")
        ):
            output = io.StringIO()
            with redirect_stdout(output):
                code = fresh.main(["--accept"])
        self.assertEqual(code, fresh.EXIT_FAILED)
        self.assertIsNone(fresh._inventory_module)
        self.assertIs(fresh.load_inventory(), fresh._inventory_module)

    def test_each_changed_input_is_rejected(self):
        self.write_inputs()
        for relative in INPUT_IDS:
            with self.subTest(relative=relative):
                self.write_inputs()
                target = self.root / relative
                target.write_bytes(target.read_bytes() + b"\n")
                self.assert_rejected(relative)

    def test_missing_input_and_bad_file_shapes_are_rejected(self):
        self.write_inputs()
        (self.root / "crates/alloto-credentials/Cargo.toml").unlink()
        self.assert_rejected("crates/alloto-credentials/Cargo.toml")

        self.write_inputs()
        target = self.root / "crates/alloto-desktop/Cargo.toml"
        target.unlink()
        os.symlink(REPO_ROOT / "crates/alloto-desktop/Cargo.toml", target)
        self.assert_rejected("crates/alloto-desktop/Cargo.toml")

        self.write_inputs()
        crate = self.root / "crates/alloto-core"
        moved = self.root / "alloto-core-real"
        shutil.copytree(crate, moved)
        shutil.rmtree(crate)
        os.symlink(moved, crate)
        self.assert_rejected("crates/alloto-core")

    def test_registry_checksum_delta_is_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        header, blocks = split_lock(real.decode("utf-8"))
        for index, block in enumerate(blocks):
            if "registry+https://github.com/rust-lang/crates.io-index" in block:
                blocks[index] = re.sub(
                    r'checksum = "([0-9a-f])',
                    lambda match: 'checksum = "'
                    + ("1" if match.group(1) != "1" else "0"),
                    block,
                    count=1,
                )
                break
        else:
            raise AssertionError("no registry package found")
        lock = join_lock(header, blocks)
        self.write_inputs(lock)
        document = with_lock_pin(self.document(), lock)
        self.assert_rejected("registry/Git records changed", document)

    def test_git_record_delta_is_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        header, blocks = split_lock(real.decode("utf-8"))
        for index, block in enumerate(blocks):
            if "git+https://github.com/zed-industries/gpui" in block:
                version = re.search(r'version = "([^"]+)"', block)
                assert version is not None
                blocks[index] = block.replace(
                    f'version = "{version.group(1)}"', 'version = "0.2.99"', 1
                )
                break
        else:
            raise AssertionError("no Git package found")
        lock = join_lock(header, blocks)
        self.write_inputs(lock)
        document = with_lock_pin(self.document(), lock)
        self.assert_rejected("registry/Git records changed", document)

    def test_missing_reviewed_workspace_edge_is_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        for package, edge in (
            ("alloto-core", "tempfile"),
            ("alloto-core", "toml_edit 0.22.27"),
            ("alloto-desktop", "serde_json"),
        ):
            with self.subTest(package=package, edge=edge):
                lock = edit_lock(
                    real,
                    package,
                    "0.1.0",
                    lambda block, edge=edge: block.replace(f' "{edge}",\n', "", 1),
                )
                self.write_inputs(lock)
                document = with_lock_pin(self.document(), lock)
                self.assert_rejected(
                    f"missing reviewed workspace edge: {edge}", document
                )

    def test_unreviewed_workspace_edge_is_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        lock = edit_lock(
            real,
            "alloto-credentials",
            "0.1.0",
            lambda block: block.replace(
                "dependencies = [\n", 'dependencies = [\n "sha2",\n', 1
            ),
        )
        self.write_inputs(lock)
        document = with_lock_pin(self.document(), lock)
        self.assert_rejected("not the reviewed #42 delta", document)

    def test_workspace_identity_delta_is_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        lock = edit_lock(
            real,
            "alloto-credentials",
            "0.1.0",
            lambda block: block.replace('version = "0.1.0"', 'version = "0.1.1"', 1),
        )
        self.write_inputs(lock)
        document = with_lock_pin(self.document(), lock)
        self.assert_rejected("reviewed dependency ledger", document)

    def test_missing_records_and_extra_records_are_rejected(self):
        real = (REPO_ROOT / "Cargo.lock").read_bytes()
        header, blocks = split_lock(real.decode("utf-8"))
        registry = next(
            index
            for index, block in enumerate(blocks)
            if "registry+https://github.com/rust-lang/crates.io-index" in block
        )
        git = next(
            index
            for index, block in enumerate(blocks)
            if "git+https://github.com/zed-industries/gpui" in block
        )
        for index, want in ((registry, "counts"), (git, "counts")):
            with self.subTest(kind=want, index=index):
                removed = join_lock(header, blocks[:index] + blocks[index + 1 :])
                self.write_inputs(removed)
                document = with_lock_pin(self.document(), removed)
                self.assert_rejected(want, document)

        extra = join_lock(
            header,
            [
                *blocks,
                '\nname = "cfg-if"\nversion = "9.9.9"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "baf1de4339761588bc0619e3cbc0120ee582ebb74b53b4efbf79117bd2da40fd"\n\n',
            ],
        )
        self.write_inputs(extra)
        document = with_lock_pin(self.document(), extra)
        self.assert_rejected("counts", document)

    def test_verified_historical_ledger_is_the_exact_pinned_42_body(self):
        ledger = intake.verified_historical_ledger(REPO_ROOT)
        self.assertEqual(ledger["schema"], 1)
        self.assertEqual(ledger["lock_sha256"], HISTORICAL_LOCK_SHA256)
        self.assertEqual(ledger["ledger_sha256"], HISTORICAL_LEDGER_SHA256)
        self.assertEqual(ledger["counts"], REVIEWED_COUNTS)
        inventory = intake.load_inventory()
        self.assertEqual(
            inventory.ledger_digest(ledger), HISTORICAL_LEDGER_SHA256
        )
        self.assertEqual(
            sorted(
                (entry["name"], entry["version"])
                for entry in ledger["packages"]
                if entry["kind"] == "workspace"
            ),
            [
                ("alloto-core", "0.1.0"),
                ("alloto-credentials", "0.1.0"),
                ("alloto-desktop", "0.1.0"),
            ],
        )
        self.assertEqual(
            sum(entry["kind"] == "registry" for entry in ledger["packages"]), 638
        )
        self.assertEqual(
            sum(entry["kind"] == "git" for entry in ledger["packages"]), 18
        )

    def test_explicit_successor_plans_match_the_full_historical_artifact_set(self):
        plan = intake.verify_external_plans(REPO_ROOT)
        historical = intake.verified_historical_ledger(REPO_ROOT)
        registry = intake.load_planner("d1_registry_intake")
        git = intake.load_planner("d1_git_source_intake")
        self.assertEqual(
            plan["registry_artifacts"],
            registry.plan_registry_artifacts(historical),
        )
        self.assertEqual(plan["git_packages"], git.plan_git_packages(historical))
        self.assertEqual(plan["registry_set_sha256"], HISTORICAL_REGISTRY_SET_SHA256)
        self.assertEqual(plan["git_set_sha256"], HISTORICAL_GIT_SET_SHA256)
        self.assertEqual(len(plan["registry_artifacts"]), 638)
        self.assertEqual(len(plan["git_packages"]), 18)

    def test_bad_proof_refuses_before_loading_any_planner(self):
        document = self.document()
        document["historical"]["ledger_sha256"] = "0" * 64
        with (
            mock.patch.object(intake, "load_manifest", return_value=document),
            mock.patch.object(
                intake, "load_planner", side_effect=AssertionError("planner read")
            ) as planner,
        ):
            with self.assertRaises(intake.SuccessorInputRejected):
                intake.verify_external_plans(REPO_ROOT)
        planner.assert_not_called()

    def test_changed_manifest_refuses_before_loading_any_planner(self):
        path = self.root / "manifest.json"
        path.write_bytes(intake.MANIFEST_PATH.read_bytes() + b"\n")
        with (
            mock.patch.object(intake, "MANIFEST_PATH", path),
            mock.patch.object(
                intake, "load_planner", side_effect=AssertionError("planner read")
            ) as planner,
        ):
            with self.assertRaises(intake.SuccessorInputRejected) as caught:
                intake.verify_external_plans(REPO_ROOT)
        self.assertIn("manifest bytes changed", str(caught.exception))
        planner.assert_not_called()

    def test_changed_successor_input_refuses_before_loading_any_planner(self):
        self.write_inputs()
        lock = self.root / "Cargo.lock"
        lock.write_bytes(lock.read_bytes() + b"\n")
        with mock.patch.object(
            intake, "load_planner", side_effect=AssertionError("planner read")
        ) as planner:
            with self.assertRaises(intake.SuccessorInputRejected) as caught:
                intake.verify_external_plans(self.root)
        self.assertIn("Cargo.lock", str(caught.exception))
        planner.assert_not_called()

    def test_cli_accepts_with_fixed_identifiers_only(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = intake.main([])
        self.assertEqual(code, intake.EXIT_OK)
        text = output.getvalue()
        report = json.loads(text)
        self.assertEqual(report["status"], "ok")
        self.assertEqual([entry["id"] for entry in report["inputs"]], INPUT_IDS)
        self.assertNotIn(str(REPO_ROOT), text)

    def test_cli_rejects_arguments_before_reading(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = intake.main(["--accept"])
        self.assertEqual(code, intake.EXIT_FAILED)
        self.assertEqual(json.loads(output.getvalue())["status"], "failed")

    def test_cli_rejects_changed_tree_without_absolute_paths(self):
        self.write_inputs()
        lock = self.root / "Cargo.lock"
        lock.write_bytes(lock.read_bytes() + b"\n")
        output = io.StringIO()
        with mock.patch.object(intake, "REPO_ROOT", self.root):
            with redirect_stdout(output):
                code = intake.main([])
        self.assertEqual(code, intake.EXIT_FAILED)
        text = output.getvalue()
        self.assertIn("Cargo.lock", text)
        self.assertNotIn(str(self.root), text)


if __name__ == "__main__":
    unittest.main()
