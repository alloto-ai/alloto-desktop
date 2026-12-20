"""Synthetic contract tests for the dormant D Claude-3p disk round trip.

These tests never run the fixed workload under an OS sandbox, never compile or
execute candidate code, never touch a real HOME and never create a Claude
desktop profile. They cover the fixed manifest, the workload source contract,
the artifact selection, the marker contract, the final-state verifier, the
hosted gate and the staged workflow text only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


disk = load_module("d_claude_disk_trial", HERE / "d_claude_disk_trial.py")
# The disk loader already re-verified the isolation manifest and fixture pins.
isolation = disk.isolation
WORKLOAD_SOURCE = REPO_ROOT / disk.WORKLOAD_SOURCE


def read_manifest() -> dict:
    return json.loads(disk.MANIFEST_PATH.read_text(encoding="utf-8"))


def write_json(document: dict) -> Path:
    handle = tempfile.NamedTemporaryFile(
        "w", prefix="alloto-d-disk-manifest-", suffix=".json", delete=False
    )
    try:
        handle.write(json.dumps(document))
    finally:
        handle.close()
    return Path(handle.name)


def workload_stdout(marker: dict | None = None, *, extra: list[str] | None = None) -> str:
    if marker is None:
        marker = valid_marker()
    # Mirror libtest's real --nocapture shape: the marker follows the test's
    # " ... " prefix on the same line, and "ok" is a separate line.
    lines = [
        "running 1 test",
        f"test {disk.TEST_NAME} ... {disk.RESULT_MARKER}{json.dumps(marker)}",
        "ok",
    ]
    lines.extend(extra or [])
    lines.append(
        "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
        "106 filtered out; finished in 0.00s"
    )
    return "\n".join(lines) + "\n"


def valid_boundary() -> dict:
    return {
        "config_read": "allowed",
        "host_read": "denied:eacces",
        "home_write": "denied:eperm",
        "home_create": "denied:eacces",
        "other_scratch_write": "denied:eacces",
        "loopback": "allowed",
        "external": "denied:eacces",
    }


def valid_marker() -> dict:
    return {
        "schema": 1,
        "kind": disk.WORKLOAD_KIND,
        "status": "passed",
        "candidate_execution": False,
        "write_suite": False,
        "phases": list(disk.PHASES),
        "boundary": valid_boundary(),
        "checks": {name: True for name in sorted(disk.CHECK_NAMES)},
        "receipts": 2,
        "config_bytes": len(disk.SEED),
    }


class ManifestTests(unittest.TestCase):
    def test_fixed_manifest_is_approved_and_pins_everything(self):
        manifest = disk.load_manifest()
        self.assertTrue(manifest["approved"])
        self.assertFalse(manifest["candidate_execution"])
        self.assertFalse(manifest["write_suite"])
        self.assertEqual(
            disk.APPROVED_MANIFEST_SHA256,
            disk.hosted.sha256_file(disk.MANIFEST_PATH),
        )
        self.assertEqual(
            manifest["isolation"]["manifest_sha256"],
            isolation.APPROVED_MANIFEST_SHA256,
        )
        self.assertEqual(
            manifest["workload"]["source_sha256"],
            disk.hosted.sha256_file(WORKLOAD_SOURCE),
        )
        self.assertEqual(
            manifest["fixture"]["seed_sha256"], disk._sha256_bytes(disk.SEED)
        )
        self.assertEqual(
            manifest["fixture"]["applied_sha256"], disk._sha256_bytes(disk.APPLIED)
        )
        self.assertFalse(manifest["workload"]["artifact_report"].startswith("/"))

    def test_fixed_manifest_pin_rejects_a_changed_manifest(self):
        with mock.patch.object(disk, "APPROVED_MANIFEST_SHA256", "0" * 64):
            with self.assertRaises(disk.GuardFailed):
                disk.load_manifest()

    def test_manifest_rejects_every_material_tamper(self):
        base = read_manifest()
        cases = []

        def changed(mutator):
            document = json.loads(json.dumps(base))
            mutator(document)
            cases.append(document)

        changed(lambda document: document.update(schema=2))
        changed(lambda document: document.update(kind="another-lane"))
        changed(lambda document: document.update(approved=False))
        changed(lambda document: document.update(candidate_execution=True))
        changed(lambda document: document.update(write_suite=True))
        changed(lambda document: document["isolation"].update(harness="other.py"))
        changed(lambda document: document["isolation"].update(manifest_sha256="0" * 64))
        changed(lambda document: document["isolation"].update(fixture_sha256="0" * 64))
        changed(lambda document: document["workload"].update(source="other.rs"))
        changed(lambda document: document["workload"].update(source_sha256="0" * 64))
        changed(lambda document: document["workload"].update(package="other"))
        changed(lambda document: document["workload"].update(package_version="9.9.9"))
        changed(lambda document: document["workload"].update(manifest="Cargo.toml"))
        changed(lambda document: document["workload"].update(source_root="src/main.rs"))
        changed(lambda document: document["workload"].update(test_name="other::test"))
        changed(lambda document: document["workload"].update(
            artifact_report="/tmp/artifacts.jsonl"))
        changed(lambda document: document["workload"].update(
            artifact_report="target/../artifacts.jsonl"))
        changed(lambda document: document["workload"].update(target_dir="build"))
        changed(lambda document: document["workload"].update(profile="release"))
        changed(lambda document: document["fixture"].update(seed_sha256="0" * 64))
        changed(lambda document: document["fixture"].update(applied_sha256="0" * 64))
        changed(lambda document: document["fixture"].update(seed_field_hex="00"))
        changed(lambda document: document["fixture"].update(applied_field_hex="00"))
        changed(lambda document: document["fixture"].update(stale_field_hex="00"))
        changed(lambda document: document["allowed"].update(
            config_library=".config/Claude"))
        changed(lambda document: document["allowed"].update(
            backup_root=".config/Claude-3p/configLibrary/backup"))
        changed(lambda document: document["allowed"].update(config_file="other.json"))
        changed(lambda document: document["protected"].update(
            synthetic_host_home="another-host"))
        changed(lambda document: document["protected"].update(
            home_read_deny_dirs=[".config"]))
        changed(lambda document: document["protected"].update(home_canaries=[]))
        changed(lambda document: document["protected"].update(host_canaries=[]))
        changed(lambda document: document["network"].update(loopback="denied"))
        changed(lambda document: document["network"].update(external="allowed"))
        changed(lambda document: document["network"].update(
            external_host="203.0.113.1"))
        changed(lambda document: document["network"].update(external_port=10))
        changed(lambda document: document["trial"].update(
            isolation_env="ALLOTO_OTHER"))
        changed(lambda document: document["trial"].update(disk_env="ALLOTO_OTHER"))

        for document in cases:
            path = write_json(document)
            try:
                with self.subTest(document=document):
                    with self.assertRaises(disk.GuardFailed):
                        disk.load_manifest(path)
            finally:
                path.unlink(missing_ok=True)

    def test_manifest_refuses_a_missing_or_non_json_file(self):
        with tempfile.TemporaryDirectory() as raw:
            missing = Path(raw) / "missing.json"
            with self.assertRaises(disk.GuardFailed):
                disk.load_manifest(missing)
            broken = Path(raw) / "broken.json"
            broken.write_text("{", encoding="utf-8")
            with self.assertRaises(disk.GuardFailed):
                disk.load_manifest(broken)

    def test_check_manifest_cli_is_read_only(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(disk.main(["--check-manifest"]), 0)
        report = json.loads(output.getvalue())
        self.assertEqual(report["status"], "approved")
        self.assertFalse(report["candidate_execution"])
        self.assertFalse(report["write_suite"])
        self.assertEqual(
            report["workload_source_sha256"],
            disk.load_manifest()["workload"]["source_sha256"],
        )


class WorkloadSourceTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKLOAD_SOURCE.read_text(encoding="utf-8")
        self.transition = (REPO_ROOT / "crates/alloto-core/src/claude_desktop/transition.rs").read_text(
            encoding="utf-8"
        )

    def test_module_is_registered_under_the_macos_test_configuration_only(self):
        self.assertIn(
            '#[cfg(all(test, target_os = "macos"))]\nmod disk_trial;',
            self.transition,
        )
        self.assertNotIn("pub mod disk_trial", self.transition)
        self.assertNotIn("mod disk_trial;", (REPO_ROOT / "crates/alloto-core/src/lib.rs").read_text(encoding="utf-8"))

    def test_workload_composes_the_reviewed_primitives_and_fixed_bytes(self):
        for token in (
            disk.RESULT_MARKER.strip(),
            disk.TEST_NAME,
            "BackendLease::synthetic()",
            "apply(",
            "restore(",
            "restore_inference_models",
            "opaque-placeholder-not-a-credential",
            ".alloto-tmp",
            "0o600",
            "private_permissions_preserved",
            "fixture",
        ):
            self.assertIn(token, self.text, token)
        self.assertIn(
            "fixture owns exclusive access to that synthetic profile",
            self.text,
        )
        self.assertIn("not** a native compare-and-swap", self.text)
        self.assertIn(
            "ALLOTO_D_CLAUDE_DISK_RESULT",
            self.text,
        )

    def test_workload_accepts_no_command_or_caller_path(self):
        for forbidden in (
            "std::env::args",
            "args_os",
            "Command::new",
            "std::process",
            "/Users/",
            "https://",
            "http://",
            "include_str!",
        ):
            self.assertNotIn(forbidden, self.text, forbidden)

    def test_workload_network_controls_are_the_fixed_test_net_endpoints(self):
        self.assertIn("Ipv4Addr::new(192, 0, 2, 1)", self.text)
        self.assertIn("EXTERNAL_PORT: u16 = 9", self.text)
        self.assertIn("Ipv4Addr::LOCALHOST", self.text)

    def test_workload_has_no_production_lease_constructor(self):
        self.assertNotIn("#[cfg(not(test))]", self.text)
        self.assertNotIn("pub(crate) fn native()", self.text)
        self.assertIn("BackendLease::synthetic()", self.text)
        self.assertNotIn("BackendLease::new()", self.text)


class MarkerTests(unittest.TestCase):
    def test_valid_marker_and_libtest_footer_are_accepted(self):
        report = disk.parse_workload_output(workload_stdout())
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["receipts"], 2)

    def test_marker_must_appear_exactly_once(self):
        marker = valid_marker()
        for stdout in (
            workload_stdout().replace(f"{disk.RESULT_MARKER}", ""),
            workload_stdout() + f"{disk.RESULT_MARKER}{json.dumps(marker)}\n",
            workload_stdout() + "FAILED\n",
            workload_stdout() + "thread panicked at synthetic\n",
            workload_stdout().replace(
                f"test {disk.TEST_NAME} ... ", "test another::test ... "
            ),
            workload_stdout().replace("test result: ok.", "test result: FAILED."),
        ):
            with self.subTest(stdout=stdout[:80]):
                with self.assertRaises(disk.GuardFailed):
                    disk.parse_workload_output(stdout)

    def test_marker_rejects_every_material_tamper(self):
        cases = []
        for mutator in (
            lambda marker: marker.update(schema=2),
            lambda marker: marker.update(kind="other"),
            lambda marker: marker.update(status="skipped-local"),
            lambda marker: marker.update(candidate_execution=True),
            lambda marker: marker.update(write_suite=True),
            lambda marker: marker.update(phases=list(reversed(disk.PHASES))),
            lambda marker: marker["boundary"].pop("external"),
            lambda marker: marker["boundary"].update(external="timeout"),
            lambda marker: marker["boundary"].update(external="denied"),
            lambda marker: marker["boundary"].update(home_write="allowed"),
            lambda marker: marker["boundary"].update(extra="denied"),
            lambda marker: marker["checks"].pop("stale_restore_refused"),
            lambda marker: marker["checks"].update(private_permissions_preserved=False),
            lambda marker: marker["checks"].update(extra=True),
            lambda marker: marker.update(receipts=1),
            lambda marker: marker.update(config_bytes=1),
            lambda marker: marker.update(extra="x"),
        ):
            marker = valid_marker()
            mutator(marker)
            cases.append(marker)
        for marker in cases:
            with self.subTest(marker=marker):
                with self.assertRaises(disk.GuardFailed):
                    disk.parse_workload_output(workload_stdout(marker))

    def test_marker_parser_is_strict_json(self):
        marker = valid_marker()
        raw = json.dumps(marker)
        duplicated = raw[:-1] + ',"status":"passed"}'
        stdout = (
            "running 1 test\n"
            f"test {disk.TEST_NAME} ... {disk.RESULT_MARKER}{duplicated}\n"
            "ok\n"
            "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; "
            "106 filtered out; finished in 0.00s\n"
        )
        with self.assertRaises(disk.GuardFailed):
            disk.parse_workload_output(stdout)


class ArtifactSelectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="alloto-d-disk-repo-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "crates/alloto-core/src").mkdir(parents=True)
        (self.root / "crates/alloto-core/Cargo.toml").write_text("[package]\n", encoding="utf-8")
        (self.root / "crates/alloto-core/src/lib.rs").write_text("", encoding="utf-8")
        self.target = self.root / "target/debug"
        self.target.mkdir(parents=True)
        self.executable = self.target / "deps/alloto_core-0123456789abcdef"
        self.executable.parent.mkdir(parents=True)
        self.executable.write_bytes(b"synthetic executable")
        self.executable.chmod(0o755)
        self.report = self.root / "target/alloto-d-claude-disk-artifacts.jsonl"

    def row(self, *, executable=None, package_id=None, src_path=None, name="alloto_core"):
        package_dir = self.root / "crates/alloto-core"
        return {
            "reason": "compiler-artifact",
            "package_id": package_id or f"path+{package_dir.as_uri()}#0.1.0",
            "manifest_path": str(package_dir / "Cargo.toml"),
            "target": {
                "kind": ["lib"],
                "name": name,
                "src_path": src_path or str(package_dir / "src/lib.rs"),
            },
            "profile": {"test": True, "debug": True},
            "executable": str(executable or self.executable),
        }

    def write_report(self, rows: list[dict]) -> None:
        self.report.write_text(
            "".join(json.dumps(row) + "\n" for row in rows), encoding="utf-8"
        )

    def test_selects_the_single_reviewed_deps_artifact(self):
        self.write_report([self.row()])
        selected = disk.select_workload(disk.load_manifest(), repo_root=self.root)
        self.assertEqual(selected, self.executable)

    def test_accepts_the_cargo_1_100_build_directory_layout(self):
        layout = self.target / "build/alloto-core-0123456789abcdef/out"
        layout.mkdir(parents=True)
        executable = layout / "alloto_core-0123456789abcdef"
        executable.write_bytes(b"synthetic executable")
        executable.chmod(0o755)
        self.write_report([self.row(executable=executable)])
        self.assertEqual(
            disk.select_workload(disk.load_manifest(), repo_root=self.root), executable
        )

    def test_refuses_an_ambiguous_or_foreign_artifact(self):
        cases = [
            [],
            [self.row(), self.row()],
            [self.row(name="other-crate")],
            [self.row(package_id="path+file:///tmp/other#0.1.0")],
            [self.row(src_path="/tmp/other.rs")],
            [self.row(executable=self.root / "outside")],
        ]
        for rows in cases:
            with self.subTest(rows=rows):
                self.write_report(rows)
                with self.assertRaises(disk.GuardFailed):
                    disk.select_workload(disk.load_manifest(), repo_root=self.root)

    def test_refuses_a_missing_report_or_unsafe_executable(self):
        with self.assertRaises(disk.GuardFailed):
            disk.select_workload(disk.load_manifest(), repo_root=self.root)
        self.report.write_text(json.dumps(self.row()) + "\n", encoding="utf-8")
        self.executable.chmod(0o644)
        with self.assertRaises(disk.GuardFailed):
            disk.select_workload(disk.load_manifest(), repo_root=self.root)


def receipt_document(
    receipt_id: int, previous: bytes, written: bytes, *, present: bool = True
) -> dict:
    return {
        "schema": 1,
        "kind": disk.WORKLOAD_KIND,
        "id": receipt_id,
        "predecessor": None,
        "binding": dict(disk.FIXED_BINDING),
        "previous_present": present,
        "previous_hex": previous.hex(),
        "written_hex": written.hex(),
    }


class TrialStateVerifierTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(
            tempfile.mkdtemp(prefix="alloto-d-disk-verify-")
        ).resolve()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.config_library = self.base / "home/.config/Claude-3p/configLibrary"
        self.backup_root = self.base / "home/.alloto/backups/Claude-3p/configLibrary"
        self.config_library.mkdir(parents=True)
        self.backup_root.mkdir(parents=True)
        self.paths = {
            "config_file": self.config_library / "inferenceModels.json",
            "config_library": self.config_library,
            "backup_root": self.backup_root,
            "state_file": self.backup_root / "state.json",
            "sequence": self.backup_root / "sequence",
        }
        self.write(self.paths["config_file"], disk.SEED)
        self.write(
            self.paths["state_file"],
            json.dumps(
                {
                    "schema": 1,
                    "kind": disk.WORKLOAD_KIND,
                    "binding": dict(disk.FIXED_BINDING),
                    "live": None,
                    "last": 4,
                }
            ).encode(),
        )
        self.write(self.paths["sequence"], b"4\n")
        self.write_receipt(1, disk.SEED_FIELD, disk.APPLIED_FIELD)
        self.write_receipt(2, disk.APPLIED_FIELD, disk.STALE_FIELD)

    @staticmethod
    def write(path: Path, data: bytes) -> None:
        path.write_bytes(data)
        path.chmod(0o600)

    def write_receipt(self, receipt_id: int, previous: bytes, written: bytes) -> None:
        self.write(
            self.backup_root / f"receipt-{receipt_id}.json",
            json.dumps(receipt_document(receipt_id, previous, written)).encode(),
        )

    def verify(self):
        return disk.verify_trial_state(self.paths, disk.load_manifest())

    def test_valid_final_state_is_accepted(self):
        state = self.verify()
        self.assertEqual(state["receipts"]["ids"], [1, 2])
        self.assertEqual(state["config"]["bytes"], len(disk.SEED))

    def test_every_material_divergence_is_refused(self):
        mutations = (
            lambda: self.paths["config_file"].write_bytes(disk.APPLIED),
            lambda: self.paths["config_file"].chmod(0o644),
            lambda: (self.config_library / "extra").write_text("x"),
            lambda: self.write(self.paths["config_file"], disk.SEED + b"\n"),
            lambda: self.write(self.paths["state_file"], b"{}"),
            lambda: self.write(self.paths["sequence"], b"5\n"),
            lambda: self.write(
                self.backup_root / "receipt-3.json",
                json.dumps(receipt_document(3, disk.SEED_FIELD, disk.APPLIED_FIELD)).encode(),
            ),
            lambda: self.write(
                self.backup_root / "receipt-1.json",
                json.dumps(
                    dict(
                        receipt_document(1, disk.SEED_FIELD, disk.APPLIED_FIELD),
                        previous_hex=disk.SEED.hex(),
                    )
                ).encode(),
            ),
            lambda: self.write(
                self.backup_root / "receipt-1.json",
                json.dumps(
                    dict(
                        receipt_document(1, disk.SEED_FIELD, disk.APPLIED_FIELD),
                        note="x",
                    )
                ).encode(),
            ),
            lambda: self.write(
                self.backup_root / "receipt-1.json",
                b'{"opaque-placeholder-not-a-credential":true}',
            ),
            lambda: (self.backup_root / "unexpected").write_text("x"),
        )
        for index, mutate in enumerate(mutations):
            with self.subTest(index=index):
                mutate()
                with self.assertRaises(disk.GuardFailed):
                    self.verify()


class HostedGateTests(unittest.TestCase):
    def base_env(self) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "ALLOTO_D_CLAUDE_ISOLATION_TRIAL": "1",
            "ALLOTO_D_CLAUDE_DISK_TRIAL": "1",
        }

    def test_exact_hosted_main_trial_is_accepted(self):
        disk.require_disk_trial(
            environ=self.base_env(), platform="darwin", euid=501
        )

    def test_missing_or_changed_disk_opt_in_is_refused(self):
        for value in (None, "0", "true", "changed"):
            env = self.base_env()
            if value is None:
                env.pop("ALLOTO_D_CLAUDE_DISK_TRIAL")
            else:
                env["ALLOTO_D_CLAUDE_DISK_TRIAL"] = value
            with self.subTest(value=value):
                with self.assertRaises(isolation.IsolationUnavailable):
                    disk.require_disk_trial(environ=env, platform="darwin", euid=501)

    def test_established_isolation_gate_still_applies(self):
        for key in self.base_env():
            env = self.base_env()
            env.pop(key)
            with self.subTest(missing=key):
                with self.assertRaises(isolation.IsolationUnavailable):
                    disk.require_disk_trial(environ=env, platform="darwin", euid=501)
        with self.assertRaises(isolation.IsolationUnavailable):
            disk.require_disk_trial(
                environ=self.base_env(), platform="linux", euid=501
            )
        with self.assertRaises(isolation.IsolationUnavailable):
            disk.require_disk_trial(
                environ=self.base_env(), platform="darwin", euid=0
            )


class BoundaryOrderTests(unittest.TestCase):
    def test_boundary_proof_runs_before_the_workload_is_selected(self):
        with (
            mock.patch.object(disk, "require_disk_trial"),
            mock.patch.object(
                isolation,
                "prove_boundary",
                side_effect=disk.GuardFailed("synthetic boundary failure"),
            ),
            mock.patch.object(disk, "select_workload") as select,
        ):
            with self.assertRaises(disk.GuardFailed):
                disk.prove_disk_round_trip()
        select.assert_not_called()

    def test_a_non_passed_boundary_proof_blocks_the_workload(self):
        with (
            mock.patch.object(disk, "require_disk_trial"),
            mock.patch.object(
                isolation,
                "prove_boundary",
                return_value={"status": "refused"},
            ),
            mock.patch.object(disk, "select_workload") as select,
        ):
            with self.assertRaises(disk.GuardFailed):
                disk.prove_disk_round_trip()
        select.assert_not_called()


class CliRefusalTests(unittest.TestCase):
    def test_no_arguments_refuses_without_running_anything(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(disk.main([]), disk.EXIT_ISOLATION_UNAVAILABLE)
        self.assertIn("dormant D disk foundation", stderr.getvalue())

    def test_prove_disk_round_trip_refuses_without_the_exact_hosted_trial(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                disk.main(
                    ["--prove-disk-round-trip"],
                    environ={},
                    platform="darwin",
                    euid=501,
                ),
                disk.EXIT_ISOLATION_UNAVAILABLE,
            )
        self.assertIn("hosted macOS trial", stderr.getvalue())

    def test_candidate_or_arbitrary_command_is_not_an_accepted_argument(self):
        with contextlib.redirect_stderr(io.StringIO()):
            for argv in (
                ["--prove-disk-round-trip", "--", "/bin/sh"],
                ["--prove-disk-round-trip", "--candidate", "abc"],
                ["--check-manifest", "/Users/someone"],
            ):
                with self.subTest(argv=argv):
                    with self.assertRaises(SystemExit):
                        disk.main(argv)

    def test_both_modes_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                disk.main(["--check-manifest", "--prove-disk-round-trip"])


@unittest.skipUnless(sys.platform == "darwin", "the synthetic tree is a macOS path")
class SyntheticTreeTests(unittest.TestCase):
    def test_prepare_tree_creates_only_private_empty_roots_and_canaries(self):
        manifest = disk.load_manifest()
        paths = disk._prepare_tree(manifest)
        try:
            self.assertEqual(paths["base"].parent, Path("/private/var/tmp"))
            self.assertEqual(list(paths["config_library"].iterdir()), [])
            self.assertEqual(list(paths["backup_root"].iterdir()), [])
            for relative in manifest["protected"]["home_canaries"]:
                canary = paths["home"] / relative
                self.assertEqual(stat.S_IMODE(canary.stat().st_mode), 0o600)
            for directory in (paths["home"], paths["host"], paths["config_library"]):
                self.assertEqual(stat.S_IMODE(directory.stat().st_mode), 0o700)
            self.assertTrue((paths["host"] / ".ssh/id_synthetic").is_file())
        finally:
            shutil.rmtree(paths["base"], ignore_errors=True)


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = HERE.parents[1] / ".github/workflows/d-claude-disk-trial.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line
            for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_trust_guard_is_first_and_names_this_workflow(self):
        self.assertLess(
            self.active.index("Trust guard before"),
            self.active.index("uses: actions/"),
        )
        first_step = self.active.split("- name:", 1)[1].split("- name:", 1)[0]
        for guard in (
            'test "$GITHUB_EVENT_NAME" = "workflow_dispatch"',
            'test "$GITHUB_REPOSITORY" = "alloto-ai/alloto-desktop"',
            'test "$GITHUB_REF" = "refs/heads/main"',
            "GITHUB_WORKFLOW_REF",
            "d-claude-disk-trial.yml@refs/heads/main",
            "'^[0-9a-f]{64}$'",
        ):
            self.assertIn(guard, first_step)

    def test_pinned_checkout_and_head_verification_precede_repo_code(self):
        self.assertIn(
            "uses: actions/checkout@"
            "3d3c42e5aac5ba805825da76410c181273ba90b1",
            self.active,
        )
        self.assertIn("ref: ${{ github.sha }}", self.active)
        self.assertIn("persist-credentials: false", self.active)
        self.assertIn("git rev-parse HEAD", self.active)
        self.assertIn("git status --porcelain", self.active)
        for later in (
            "python3 -B -m unittest",
            "cargo test",
            "d_claude_disk_trial.py --prove-disk-round-trip",
        ):
            self.assertLess(self.active.index("Verify exact checked-out HEAD"), self.active.index(later))

    def test_compiles_the_fixed_workload_from_the_locked_graph_before_the_trial(self):
        self.assertIn("cargo test --locked -p alloto-core --lib --no-run", self.active)
        self.assertIn("--message-format=json", self.active)
        self.assertIn("target/alloto-d-claude-disk-artifacts.jsonl", self.active)
        self.assertIn("CARGO_TARGET_DIR", self.active)
        self.assertLess(
            self.active.index("cargo test --locked -p alloto-core"),
            self.active.index("d_claude_disk_trial.py --prove-disk-round-trip"),
        )

    def test_trial_step_sets_both_fixed_environment_opt_ins(self):
        self.assertIn('ALLOTO_D_CLAUDE_ISOLATION_TRIAL: "1"', self.active)
        self.assertIn('ALLOTO_D_CLAUDE_DISK_TRIAL: "1"', self.active)

    def test_dispatch_only_no_inputs_no_secrets_no_write_permissions(self):
        self.assertIn("workflow_dispatch:", self.active)
        for forbidden in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
            "inputs:",
            "secrets.",
            "contents: write",
            "sudo",
            "--offline=false",
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("contents: read", self.active)


class DocumentationTests(unittest.TestCase):
    def test_documentation_is_explicit_about_the_limits(self):
        text = (HERE / "d_claude_disk_trial.md").read_text(encoding="utf-8")
        for phrase in (
            "fixture-owned exclusivity",
            "not a native compare-and-swap",
            "does not authorise a D write suite",
            "real Claude profile",
            "no real credential",
            "not dispatched by this branch",
        ):
            self.assertIn(phrase, text)
        self.assertIn("D write-suite execution", text)


if __name__ == "__main__":
    unittest.main()
