"""Synthetic contract tests for the dormant D Claude-3p disk round trip.

These tests never run the fixed workload under an OS sandbox, never install a
toolchain or build it, never execute candidate code, never touch a real HOME
and never create a Claude desktop profile. They cover the fixed manifest, the
workload source contract, the reused #40 toolchain pins, artifact selection,
sealing, the strict read profile, the marker contract, the final-state verifier,
the hosted gate and the staged workflow text only.
"""

from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import shutil
import stat
import subprocess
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
# The disk loader already re-verified the isolation manifest, fixture, #40
# toolchain module and workload source pins.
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
        "scratch_read": "allowed",
        "read_control": "denied:eacces",
        "host_read": "denied:eacces",
        "home_write": "denied:eperm",
        "home_create": "denied:eacces",
        "other_scratch_write": "denied:eacces",
        "loopback": "denied:eperm",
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
        "receipts": 3,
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
            manifest["toolchain"]["source_sha256"],
            disk.hosted.sha256_file(REPO_ROOT / disk.TOOLCHAIN_SOURCE),
        )
        self.assertEqual(
            manifest["fixture"]["seed_sha256"], disk._sha256_bytes(disk.SEED)
        )
        self.assertEqual(
            manifest["fixture"]["read_control_sha256"],
            disk._sha256_bytes(disk.READ_CONTROL_BYTES),
        )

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
        changed(lambda document: document["toolchain"].update(source="other.py"))
        changed(lambda document: document["toolchain"].update(source_sha256="0" * 64))
        changed(lambda document: document["toolchain"].update(rust_version="9.9.9"))
        changed(lambda document: document["toolchain"].update(host_triple="other-host"))
        changed(lambda document: document["toolchain"].update(rustc_commit="0" * 40))
        changed(lambda document: document["toolchain"].update(cargo_commit="0" * 40))
        changed(lambda document: document["toolchain"].update(channel_sha256="0" * 64))
        changed(lambda document: document["toolchain"].update(archive_sha256="0" * 64))
        changed(lambda document: document["toolchain"].update(components=["rustc"]))
        changed(lambda document: document["workload"].update(source="other.rs"))
        changed(lambda document: document["workload"].update(source_sha256="0" * 64))
        changed(lambda document: document["workload"].update(package="other"))
        changed(lambda document: document["workload"].update(package_version="9.9.9"))
        changed(lambda document: document["workload"].update(manifest="Cargo.toml"))
        changed(lambda document: document["workload"].update(source_root="src/main.rs"))
        changed(lambda document: document["workload"].update(test_name="other::test"))
        changed(lambda document: document["workload"].update(feature="other-feature"))
        changed(lambda document: document["workload"].update(sealed="sealed/other"))
        changed(lambda document: document["workload"].update(read_control="other/canary"))
        changed(lambda document: document["fixture"].update(seed_sha256="0" * 64))
        changed(lambda document: document["fixture"].update(applied_sha256="0" * 64))
        changed(lambda document: document["fixture"].update(seed_field_hex="00"))
        changed(lambda document: document["fixture"].update(applied_field_hex="00"))
        changed(lambda document: document["fixture"].update(stale_field_hex="00"))
        changed(lambda document: document["fixture"].update(read_control_sha256="0" * 64))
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
        changed(lambda document: document["network"].update(loopback="allowed"))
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
                        # Toolchain constant pins are bound by load_toolchain;
                        # every other tamper fails load_manifest itself.
                        disk.load_toolchain(disk.load_manifest(path))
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
        self.assertEqual(
            report["toolchain_source_sha256"],
            disk.load_manifest()["toolchain"]["source_sha256"],
        )


class ToolchainContractTests(unittest.TestCase):
    def test_reuses_the_exact_reviewed_40_pins(self):
        manifest = disk.load_manifest()
        module = disk.load_toolchain(manifest)
        self.assertEqual(module.RUST_VERSION, manifest["toolchain"]["rust_version"])
        self.assertEqual(module.HOST_TRIPLE, manifest["toolchain"]["host_triple"])
        self.assertEqual(module.RUSTC_COMMIT, manifest["toolchain"]["rustc_commit"])
        self.assertEqual(module.CARGO_COMMIT, manifest["toolchain"]["cargo_commit"])
        self.assertEqual(
            tuple(module.REQUIRED_COMPONENTS),
            tuple(manifest["toolchain"]["components"]),
        )
        self.assertEqual(
            manifest["toolchain"]["source_sha256"],
            disk.hosted.sha256_file(REPO_ROOT / disk.TOOLCHAIN_SOURCE),
        )

    def test_a_changed_toolchain_pin_or_module_is_refused(self):
        manifest = disk.load_manifest()
        for mutate in (
            lambda pin: pin.update(rust_version="9.9.9"),
            lambda pin: pin.update(cargo_commit="0" * 40),
            lambda pin: pin.update(components=["rustc"]),
        ):
            changed = json.loads(json.dumps(manifest))
            mutate(changed["toolchain"])
            with self.subTest(changed=changed["toolchain"]):
                with self.assertRaises(disk.GuardFailed):
                    disk.load_toolchain(changed)
        for mutate in (
            lambda pin: pin.update(source="scripts/tests/other.py"),
            lambda pin: pin.update(source_sha256="0" * 64),
        ):
            changed = json.loads(json.dumps(manifest))
            mutate(changed["toolchain"])
            with self.subTest(changed=changed["toolchain"]):
                with self.assertRaises(disk.GuardFailed):
                    disk.load_toolchain(changed)


class WorkloadSourceTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKLOAD_SOURCE.read_text(encoding="utf-8")
        self.transition = (
            REPO_ROOT / "crates/alloto-core/src/claude_desktop/transition.rs"
        ).read_text(encoding="utf-8")
        self.cargo = (REPO_ROOT / "crates/alloto-core/Cargo.toml").read_text(
            encoding="utf-8"
        )

    def test_module_is_registered_under_the_private_nondefault_test_feature(self):
        self.assertIn(
            '#[cfg(all(test, feature = "d-disk-trial", target_os = "macos"))]\nmod disk_trial;',
            self.transition,
        )
        self.assertIn("d-disk-trial = []", self.cargo)
        self.assertNotIn("default = [", self.cargo)
        self.assertNotIn(
            "mod disk_trial;",
            (REPO_ROOT / "crates/alloto-core/src/lib.rs").read_text(encoding="utf-8"),
        )

    def test_workload_derives_its_root_only_from_the_working_directory(self):
        for token in (
            "std::env::current_dir()",
            "the working directory is not the fixed synthetic root",
            "read-control/canary",
            "confinement_observed_before_write",
            "staged_backup_failure_preserved_bytes",
            "rejected_receipt_field_mismatch_refused",
            "unannotated_without_receipt_noop",
            "unannotated_restore_bytes_exact",
            "StaleField",
        ):
            self.assertIn(token, self.text, token)
        self.assertNotIn("ALLOTO_D_CLAUDE_DISK_ROOT", self.text)
        self.assertNotIn("canonicalize(&self.root)", self.text)

    def test_workload_composes_the_reviewed_primitives_and_fixed_bytes(self):
        for token in (
            disk.RESULT_MARKER.strip(),
            disk.TEST_NAME,
            "BackendLease::synthetic()",
            "apply(",
            "restore(",
            "restore_inference_models",
            "RowMetadata",
            "new_with_metadata",
            "claude-official",
            "unannotated_catalog",
            "opaque-placeholder-not-a-credential",
            ".alloto-tmp",
            "0o600",
            "private_permissions_preserved",
            "fixture",
        ):
            self.assertIn(token, self.text, token)
        for fixture_bytes in (
            disk.APPLIED,
            disk.APPLIED_FIELD,
            disk.STALE_FIELD,
            disk.SEED_FIELD,
        ):
            self.assertIn(fixture_bytes.decode(), self.text)
        self.assertIn(
            "fixture owns exclusive access to that synthetic profile",
            self.text,
        )
        self.assertIn("not** a native compare-and-swap", self.text)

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

    def test_workload_evidences_the_existing_field_mismatch_only(self):
        self.assertIn("ErrorCode::StaleField", self.text)
        self.assertNotIn("ErrorCode::StaleBackup", self.text)
        self.assertNotIn("never live", self.text)
        self.assertIn("does not claim the separate live-pointer check", self.text)

    def test_workload_propagates_required_file_and_directory_syncs(self):
        self.assertIn("sync_dir_required(directory).map_err(|_| ReplaceFailure::AfterReplace)", self.text)
        self.assertIn("ReplaceFailure::BeforeReplace", self.text)
        self.assertNotIn("sync_dir_best_effort", self.text)


class MarkerTests(unittest.TestCase):
    def test_valid_marker_and_libtest_footer_are_accepted(self):
        report = disk.parse_workload_output(workload_stdout())
        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["receipts"], 3)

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
            lambda marker: marker["boundary"].pop("read_control"),
            lambda marker: marker["boundary"].update(read_control="allowed"),
            lambda marker: marker["boundary"].update(read_control="timeout"),
            lambda marker: marker["boundary"].update(scratch_read="denied"),
            lambda marker: marker["boundary"].update(loopback="allowed"),
            lambda marker: marker["boundary"].update(loopback="timeout"),
            lambda marker: marker["boundary"].update(loopback="error:61"),
            lambda marker: marker["boundary"].update(external="denied"),
            lambda marker: marker["boundary"].update(extra="denied"),
            lambda marker: marker["checks"].pop("rejected_receipt_field_mismatch_refused"),
            lambda marker: marker["checks"].pop("stale_undo_token_change_verified"),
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


class WorkloadFailureTests(unittest.TestCase):
    def run_fixture(self, result, *, snapshot=None, state=None):
        check_protected = mock.Mock(side_effect=snapshot)
        check_state = mock.Mock(return_value={}, side_effect=state)
        with (
            mock.patch.object(disk.subprocess, "run", **result),
            self.assertRaises(disk.GuardFailed) as caught,
        ):
            disk._run_confined_workload(
                ["synthetic-command"], env={}, cwd="synthetic-cwd",
                check_protected=check_protected, check_state=check_state,
            )
        check_protected.assert_called_once_with()
        if snapshot is None:
            check_state.assert_called_once_with()
        else:
            check_state.assert_not_called()
        return str(caught.exception)

    def test_abort_preserves_allowlisted_progress_and_independent_postchecks(self):
        result = subprocess.CompletedProcess(
            [], -6,
            b"\xffprivate-stdout\nALLOTO_D_CLAUDE_DISK_PHASE entered\n"
            b"ALLOTO_D_CLAUDE_DISK_PHASE startup-verified\n",
            b"private-stderr",
        )
        message = self.run_fixture({"return_value": result})
        self.assertIn("termination=signal:6", message)
        self.assertIn("phase=startup-verified", message)
        self.assertIn("snapshot=unchanged; postcondition=verified", message)
        self.assertNotIn("private-", message)

    def test_timeout_rejects_unordered_progress_and_redacts_snapshot_failure(self):
        timeout = subprocess.TimeoutExpired(
            ["/private/command"], 90,
            output=b"ALLOTO_D_CLAUDE_DISK_PHASE boundary-verified\n",
        )
        message = self.run_fixture(
            {"side_effect": timeout}, snapshot=disk.GuardFailed("/private/snapshot"),
        )
        self.assertIn("termination=timeout; phase=invalid-sequence", message)
        self.assertIn("snapshot=not-verified; postcondition=not-checked", message)
        self.assertNotIn("/private/", message)

    def test_nonzero_without_marker_does_not_claim_entry_or_restored_state(self):
        result = subprocess.CompletedProcess([], 1, b"", b"")
        message = self.run_fixture(
            {"return_value": result}, state=FileNotFoundError("/private/postcondition"),
        )
        self.assertIn("termination=exit:1; phase=not-observed", message)
        self.assertIn("snapshot=unchanged; postcondition=not-verified", message)
        self.assertNotIn("/private/", message)

    def test_zero_exit_with_malformed_report_is_not_a_pass(self):
        stdout = workload_stdout().replace(
            disk.RESULT_MARKER + "{", disk.RESULT_MARKER + '{"private-key":1, "private-key":2, ',
        )
        message = self.run_fixture({
            "return_value": subprocess.CompletedProcess([], 0, stdout.encode(), b""),
        })
        self.assertIn("termination=exit:0", message)
        self.assertIn("output=invalid", message)
        self.assertNotIn("private-key", message)

    def test_success_marker_never_substitutes_for_independent_postconditions(self):
        result = subprocess.CompletedProcess([], 0, workload_stdout().encode(), b"")
        message = self.run_fixture(
            {"return_value": result}, state=disk.GuardFailed("unexpected state"),
        )
        self.assertIn("output=valid; snapshot=unchanged; postcondition=not-verified", message)


class ReadProfileTests(unittest.TestCase):
    def profile(self):
        base = Path("/private/var/tmp/alloto-d-claude-abc")
        scratch = base / "scratch"
        return disk.build_disk_profile(
            scratch=scratch,
            config_library=scratch / "home/.config/Claude-3p/configLibrary",
            backup_root=scratch / "home/.alloto/backups/Claude-3p/configLibrary",
            synthetic_host_home=scratch / "synthetic-host-home",
            read_control=base / "read-control/canary",
            home_read_deny_dirs=[
                scratch / "home/.ssh",
                scratch / "home/.claude",
            ],
        )

    def test_read_allowlist_has_only_scratch_and_exact_runtime_files(self):
        profile = self.profile()
        self.assertIn("(deny file-read*)", profile)
        reads = profile.split("(allow file-read*\n", 1)[1].split("\n)", 1)[0]
        self.assertEqual(set(reads.splitlines()), {
            '  (subpath "/private/var/tmp/alloto-d-claude-abc/scratch")',
            '  (literal "/usr/lib/dyld")',
            '  (literal "/usr/lib/libSystem.B.dylib")',
            '  (literal "/usr/lib/libiconv.2.dylib")',
        })
        self.assertIn("(deny file-read*\n", profile)
        denied = profile.split("(deny file-read*\n", 1)[1].split("\n)", 1)[0]
        self.assertIn("synthetic-host-home", denied)
        self.assertNotIn("read-control", profile)
        self.assertIn("home/.ssh", denied)
        self.assertIn("home/.claude", denied)
        self.assertNotIn("/Users", profile)
        metadata = profile.split("(allow file-read-metadata\n", 1)[1].split("\n)", 1)[0]
        self.assertEqual(set(metadata.splitlines()), {
            '  (literal "/")',
            '  (literal "/private")',
            '  (literal "/private/var")',
            '  (literal "/private/var/tmp")',
            '  (literal "/private/var/tmp/alloto-d-claude-abc")',
        })

    def test_profile_refuses_a_read_control_inside_scratch(self):
        scratch = Path("/private/var/tmp/alloto-d-claude-abc/scratch")
        with self.assertRaises(disk.GuardFailed):
            disk.build_disk_profile(
                scratch=scratch,
                config_library=scratch / "config",
                backup_root=scratch / "backup",
                synthetic_host_home=scratch / "host",
                read_control=scratch / "read-control/canary",
                home_read_deny_dirs=[],
            )

    def test_writes_are_only_the_two_manifest_roots(self):
        profile = self.profile()
        self.assertIn("(deny file-write*)", profile)
        writes = profile.split("(allow file-write*", 1)[1]
        writes = writes.split("\n)", 1)[0]
        self.assertIn(
            "/private/var/tmp/alloto-d-claude-abc/scratch/home/.config/Claude-3p/configLibrary",
            writes,
        )
        self.assertIn(
            "/private/var/tmp/alloto-d-claude-abc/scratch/home/.alloto/backups/Claude-3p/configLibrary",
            writes,
        )
        self.assertNotIn("synthetic-host-home", writes)
        self.assertNotIn("other-scratch", writes)
        self.assertNotIn("/System", writes)

    def test_profile_has_zero_network_allowances(self):
        profile = self.profile()
        self.assertIn("(deny network*)", profile)
        self.assertNotIn("(allow network", profile)
        self.assertNotIn("network-outbound", profile)
        self.assertNotIn("localhost", profile)
        self.assertTrue(profile.endswith("(deny network*)\n"))

    def test_profile_is_deterministic_and_quotes_paths(self):
        self.assertEqual(self.profile(), self.profile())
        base = Path('/private/var/tmp/alloto-d-claude-quo"te')
        scratch = base / "scratch"
        quoted = disk.build_disk_profile(
            scratch=scratch,
            config_library=scratch / "config",
            backup_root=scratch / "backup",
            synthetic_host_home=scratch / "synthetic-host-home",
            read_control=base / "read-control/canary",
            home_read_deny_dirs=[],
        )
        self.assertIn(r'/private/var/tmp/alloto-d-claude-quo\"te', quoted)


class ArtifactSelectionTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="alloto-d-disk-repo-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        (self.root / "crates/alloto-core/src").mkdir(parents=True)
        (self.root / "crates/alloto-core/Cargo.toml").write_text(
            "[package]\n", encoding="utf-8"
        )
        (self.root / "crates/alloto-core/src/lib.rs").write_text(
            "", encoding="utf-8"
        )
        self.target = self.root / "target"
        self.metadata = "0123456789abcdef"
        self.executable = self.materialize(self.pinned_layout(self.metadata))

    def pinned_layout(self, metadata: str, *, crate: str = "alloto-core") -> Path:
        return (
            self.target
            / f"debug/build/{crate}/{metadata}/out/alloto_core-{metadata}"
        )

    def materialize(self, executable: Path) -> Path:
        executable.parent.mkdir(parents=True, exist_ok=True)
        executable.write_bytes(b"synthetic executable")
        executable.chmod(0o755)
        return executable

    def row(
        self,
        *,
        executable=None,
        package_id=None,
        src_path=None,
        name="alloto_core",
        features=("d-disk-trial",),
    ):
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
            "features": list(features),
            "executable": str(executable or self.executable),
        }

    def select(self, rows: list[dict]):
        text = "".join(json.dumps(row) + "\n" for row in rows)
        return disk.select_compiled_workload(
            text,
            target_dir=self.target,
            manifest=disk.load_manifest(),
            repo_root=self.root,
        )[0]

    def test_selects_the_single_feature_gated_artifact(self):
        self.assertEqual(self.select([self.row()]), self.executable)

    def test_accepts_the_pinned_cargo_build_directory_layout(self):
        self.assertEqual(self.select([self.row()]), self.executable)
        self.assertEqual(self.executable.parent.name, "out")
        self.assertEqual(self.executable.parent.parent.name, self.metadata)
        self.assertEqual(self.executable.parent.parent.parent.name, "alloto-core")

    def test_refuses_other_cargo_output_layouts(self):
        cases = [
            self.target / f"debug/deps/alloto_core-{self.metadata}",
            self.target
            / f"debug/build/alloto-core-{self.metadata}/out/alloto_core-{self.metadata}",
            self.pinned_layout(self.metadata, crate="other-crate"),
            self.target
            / f"debug/build/alloto-core/{self.metadata}/nested/out/alloto_core-{self.metadata}",
            self.target
            / f"debug/build/alloto-core/{self.metadata[:-2]}/out/alloto_core-{self.metadata}",
            self.target
            / f"debug/build/alloto-core/{self.metadata}/out/alloto_core-fedcba9876543210",
            self.target
            / "debug/build/alloto-core/AABBCCDDEEFF0011/out/alloto_core-aabbccddeeff0011",
        ]
        for executable in cases:
            with self.subTest(executable=executable):
                self.materialize(executable)
                with self.assertRaises(disk.GuardFailed):
                    self.select([self.row(executable=executable)])

    def test_refuses_a_redirected_cargo_build_directory(self):
        outside = self.root / "outside"
        redirected = outside / "out/alloto_core-fedcba9876543210"
        self.materialize(redirected)
        metadata = self.target / "debug/build/alloto-core/fedcba9876543210"
        metadata.parent.mkdir(parents=True, exist_ok=True)
        metadata.symlink_to(outside, target_is_directory=True)
        executable = metadata / "out/alloto_core-fedcba9876543210"
        with self.assertRaises(disk.GuardFailed):
            self.select([self.row(executable=executable)])

    def test_refuses_an_ambiguous_foreign_or_unfeatured_artifact(self):
        cases = [
            [],
            [self.row(), self.row()],
            [self.row(name="other-crate")],
            [self.row(package_id="path+file:///tmp/other#0.1.0")],
            [self.row(src_path="/tmp/other.rs")],
            [self.row(features=())],
            [self.row(features=("test-endpoint",))],
            [self.row(executable=self.root / "outside")],
        ]
        for rows in cases:
            with self.subTest(rows=rows):
                with self.assertRaises(disk.GuardFailed):
                    self.select(rows)

    def test_refuses_an_unsafe_executable(self):
        self.executable.chmod(0o644)
        with self.assertRaises(disk.GuardFailed):
            self.select([self.row()])


class SealTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="alloto-d-disk-seal-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.base = self.root / "base"
        self.base.mkdir(mode=0o700)
        (self.base / "sealed").mkdir(mode=0o700)
        self.source = self.root / "artifact"
        self.source.write_bytes(b"synthetic executable bytes")
        self.source.chmod(0o755)

    def test_seals_and_reverifies_the_exact_same_bytes(self):
        evidence = disk.seal_workload(
            self.source, self.base, disk.load_manifest()
        )
        sealed = self.base / "sealed/workload"
        self.assertEqual(evidence["sha256"], disk._sha256_bytes(self.source.read_bytes()))
        self.assertEqual(stat.S_IMODE(sealed.stat().st_mode), 0o500)
        disk._read_sealed(
            sealed, expected_sha256=evidence["sha256"], expected_size=evidence["bytes"]
        )

    def test_detects_a_changed_or_repermissioned_seal(self):
        evidence = disk.seal_workload(
            self.source, self.base, disk.load_manifest()
        )
        sealed = self.base / "sealed/workload"
        sealed.chmod(0o700)
        with self.assertRaises(disk.GuardFailed):
            disk._read_sealed(
                sealed,
                expected_sha256=evidence["sha256"],
                expected_size=evidence["bytes"],
            )
        sealed.chmod(0o500)
        sealed.chmod(0o600)
        with open(sealed, "r+b") as handle:
            handle.write(b"X")
        sealed.chmod(0o500)
        with self.assertRaises(disk.GuardFailed):
            disk._read_sealed(
                sealed,
                expected_sha256=evidence["sha256"],
                expected_size=evidence["bytes"],
            )


def receipt_document(receipt_id: int, previous: bytes, written: bytes) -> dict:
    return {
        "schema": 1,
        "kind": disk.WORKLOAD_KIND,
        "id": receipt_id,
        "predecessor": None,
        "binding": dict(disk.FIXED_BINDING),
        "previous_present": True,
        "previous_hex": previous.hex(),
        "written_hex": written.hex(),
    }


class TrialStateVerifierTests(unittest.TestCase):
    def setUp(self):
        self.base = Path(tempfile.mkdtemp(prefix="alloto-d-disk-verify-")).resolve()
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.config_library = self.base / "home/.config/Claude-3p/configLibrary"
        self.backup_root = self.base / "home/.alloto/backups/Claude-3p/configLibrary"
        self.read_control = self.base / "read-control/canary"
        self.config_library.mkdir(parents=True)
        self.backup_root.mkdir(parents=True)
        self.read_control.parent.mkdir(parents=True)
        self.paths = {
            "base": self.base,
            "config_file": self.config_library / "inferenceModels.json",
            "config_library": self.config_library,
            "backup_root": self.backup_root,
            "state_file": self.backup_root / "state.json",
            "sequence": self.backup_root / "sequence",
            "read_control": self.read_control,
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
                    "last": 7,
                }
            ).encode(),
        )
        self.write(self.paths["sequence"], b"7\n")
        self.write(self.read_control, disk.READ_CONTROL_BYTES)
        self.write_receipt(1, disk.SEED_FIELD, disk.APPLIED_FIELD)
        self.write_receipt(3, disk.APPLIED_FIELD, disk.STALE_FIELD)
        self.write_receipt(6, disk.SEED_FIELD, disk.APPLIED_FIELD)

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
        self.assertEqual(state["receipts"]["ids"], [1, 3, 6])
        self.assertEqual(state["config"]["bytes"], len(disk.SEED))
        self.assertTrue(state["read_control"]["unchanged"])

    def test_every_material_divergence_is_refused(self):
        mutations = (
            lambda: self.paths["config_file"].write_bytes(disk.APPLIED),
            lambda: self.paths["config_file"].chmod(0o644),
            lambda: (self.config_library / "extra").write_text("x"),
            lambda: self.write(self.paths["config_file"], disk.SEED + b"\n"),
            lambda: self.write(self.paths["state_file"], b"{}"),
            lambda: self.write(self.paths["sequence"], b"6\n"),
            lambda: self.write(self.read_control, b"changed\n"),
            lambda: self.write(
                self.backup_root / "receipt-2.json",
                json.dumps(
                    receipt_document(2, disk.SEED_FIELD, disk.APPLIED_FIELD)
                ).encode(),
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
            lambda: (self.backup_root / "receipt-6.json").unlink(),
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


class ProbeGateTests(unittest.TestCase):
    def base_env(self) -> dict[str, str]:
        return {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "ALLOTO_D_CLAUDE_ISOLATION_TRIAL": "1",
            "ALLOTO_D_CLAUDE_DISK_TRIAL": "1",
            "ALLOTO_D_CLAUDE_DISK_PROBE": "1",
        }

    def test_exact_hosted_main_probe_is_accepted(self):
        disk.require_disk_startup_probe(
            environ=self.base_env(), platform="darwin", euid=501
        )

    def test_missing_or_changed_probe_opt_in_is_refused(self):
        for value in (None, "0", "true", "changed"):
            env = self.base_env()
            if value is None:
                env.pop("ALLOTO_D_CLAUDE_DISK_PROBE")
            else:
                env["ALLOTO_D_CLAUDE_DISK_PROBE"] = value
            with self.subTest(value=value):
                with self.assertRaises(isolation.IsolationUnavailable):
                    disk.require_disk_startup_probe(
                        environ=env, platform="darwin", euid=501
                    )

    def test_every_existing_gate_still_applies_to_the_probe(self):
        for key in self.base_env():
            env = self.base_env()
            env.pop(key)
            with self.subTest(missing=key):
                with self.assertRaises(isolation.IsolationUnavailable):
                    disk.require_disk_startup_probe(
                        environ=env, platform="darwin", euid=501
                    )
        with self.assertRaises(isolation.IsolationUnavailable):
            disk.require_disk_startup_probe(
                environ=self.base_env(), platform="linux", euid=501
            )
        with self.assertRaises(isolation.IsolationUnavailable):
            disk.require_disk_startup_probe(
                environ=self.base_env(), platform="darwin", euid=0
            )


class ProbeProfileTests(unittest.TestCase):
    def profile(self, *, allow_writes: bool = True) -> str:
        base = Path("/private/var/tmp/alloto-d-claude-abc")
        scratch = base / "scratch"
        return disk.build_disk_profile(
            scratch=scratch,
            config_library=scratch / "home/.config/Claude-3p/configLibrary",
            backup_root=scratch / "home/.alloto/backups/Claude-3p/configLibrary",
            synthetic_host_home=scratch / "synthetic-host-home",
            read_control=base / "read-control/canary",
            home_read_deny_dirs=[
                scratch / "home/.ssh",
                scratch / "home/.claude",
            ],
            allow_writes=allow_writes,
        )

    def test_probe_profile_keeps_the_read_policy_and_denies_every_write(self):
        normal = self.profile()
        probe = self.profile(allow_writes=False)
        self.assertEqual(
            probe.split("(deny file-write*)", 1)[0],
            normal.split("(deny file-write*)", 1)[0],
        )
        suffix = probe.split("(deny file-write*)", 1)[1]
        self.assertEqual(suffix, "\n(deny network*)\n")
        self.assertNotIn("(allow file-write", probe)
        self.assertNotIn("(allow network", probe)
        self.assertNotIn("network-outbound", probe)
        self.assertTrue(probe.endswith("(deny network*)\n"))

    def test_probe_profile_still_refuses_a_read_control_inside_scratch(self):
        scratch = Path("/private/var/tmp/alloto-d-claude-abc/scratch")
        with self.assertRaises(disk.GuardFailed):
            disk.build_disk_profile(
                scratch=scratch,
                config_library=scratch / "config",
                backup_root=scratch / "backup",
                synthetic_host_home=scratch / "host",
                read_control=scratch / "read-control/canary",
                home_read_deny_dirs=[],
                allow_writes=False,
            )


class ProbeCommandTests(unittest.TestCase):
    def test_command_is_the_fixed_list_exact_selection_only(self):
        profile = Path("/private/var/tmp/alloto-d-claude-abc/run/probe.sb")
        sealed = Path("/private/var/tmp/alloto-d-claude-abc/scratch/sealed/workload")
        command = disk.build_probe_command(profile, sealed)
        self.assertEqual(
            command,
            [
                str(isolation.SANDBOX_EXEC),
                "-f",
                str(profile),
                str(sealed),
                "--list",
                "--exact",
                disk.TEST_NAME,
            ],
        )
        for forbidden in ("--nocapture", "--test-threads", "--format"):
            self.assertNotIn(forbidden, command)

    def test_child_environment_has_no_disk_opt_in_or_loopback(self):
        home = Path("/private/var/tmp/alloto-d-claude-abc/scratch/home")
        paths = {
            "home": home,
            "config_library": home / ".config" / "Claude-3p" / "configLibrary",
        }
        env = disk.build_probe_environment(paths)
        self.assertEqual(env["HOME"], str(home))
        self.assertEqual(env["TMPDIR"], str(home / "tmp"))
        self.assertEqual(env["CLAUDE_CONFIG_DIR"], str(paths["config_library"]))
        for forbidden in (
            "ALLOTO_D_CLAUDE_DISK_TRIAL",
            "ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT",
            "ALLOTO_D_CLAUDE_DISK_PROBE",
        ):
            self.assertNotIn(forbidden, env)


class ProbeListingTests(unittest.TestCase):
    def test_only_the_exact_bounded_listing_is_accepted(self):
        accepted = disk.PROBE_EXPECTED_LISTING.encode()
        self.assertTrue(
            disk._probe_listed_exact_test(
                accepted, stderr_present=False, termination="exit:0"
            )
        )
        rejected = (
            b"",
            f"{disk.TEST_NAME}: test\n".encode(),
            f"{disk.TEST_NAME}: test\n\n2 tests, 0 benchmarks\n".encode(),
            f"{disk.TEST_NAME}: test\n\n1 test, 0 benchmarks\nextra\n".encode(),
            f"other::test: test\n\n1 test, 0 benchmarks\n".encode(),
            b"\xffprivate listing\n",
            accepted[:-1] + b"x",
            accepted + b"x" * disk.MAX_PROBE_OUTPUT_BYTES,
        )
        for stdout in rejected:
            with self.subTest(stdout=stdout[:80]):
                self.assertFalse(
                    disk._probe_listed_exact_test(
                        stdout, stderr_present=False, termination="exit:0"
                    )
                )

    def test_stderr_nonzero_and_abnormal_termination_are_not_listed(self):
        accepted = disk.PROBE_EXPECTED_LISTING.encode()
        for termination in ("exit:1", "signal:6", "timeout", "launch-error"):
            with self.subTest(termination=termination):
                self.assertFalse(
                    disk._probe_listed_exact_test(
                        accepted, stderr_present=False, termination=termination
                    )
                )
        self.assertFalse(
            disk._probe_listed_exact_test(
                accepted, stderr_present=True, termination="exit:0"
            )
        )

    def test_diagnostic_format_is_capped_and_redacted(self):
        message = disk._format_probe_diagnostic(
            {
                "termination": "signal:6",
                "test_listed": "no",
                "snapshot_match": "yes",
                "postcondition": "verified",
            }
        )
        self.assertEqual(
            message,
            "termination=signal:6; test_listed=no; snapshot_match=yes; "
            "postcondition=verified",
        )
        for private in ("/private", "/Users", "libc", "stdout", "stderr"):
            self.assertNotIn(private, message)


class ProbeRunTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="alloto-d-probe-run-")).resolve()
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def run_fixture(
        self,
        *,
        stdout: bytes = b"",
        stderr: bytes = b"",
        returncode: int = 0,
        timeout: bool = False,
        snapshot=None,
        postcondition=None,
    ):
        if timeout:
            script = (
                f"import time; print({disk.PROBE_EXPECTED_LISTING!r}, end='', flush=True); "
                "time.sleep(5)"
            )
        else:
            script = (
                "import sys; "
                f"sys.stdout.buffer.write({stdout!r}); "
                f"sys.stdout.buffer.flush(); "
                f"sys.stderr.buffer.write({stderr!r}); "
                f"sys.stderr.buffer.flush(); "
            )
            if returncode < 0:
                script += (
                    "import os, signal; "
                    f"os.kill(os.getpid(), {-returncode})"
                )
            else:
                script += f"sys.exit({returncode})"
        check_snapshot = mock.Mock(side_effect=snapshot)
        check_postcondition = mock.Mock(side_effect=postcondition)
        with mock.patch.object(
            disk, "TRIAL_TIMEOUT_SECONDS", 0.3 if timeout else 5
        ):
            observation = disk._run_confined_probe(
                [sys.executable, "-c", script],
                env={"PATH": "/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE": "1"},
                cwd=str(self.root),
                work_dir=self.root,
                check_snapshot=check_snapshot,
                check_postcondition=check_postcondition,
            )
        return observation, check_snapshot, check_postcondition

    def test_child_uses_closed_stdin_and_pipes_without_file_targets(self):
        real_popen = subprocess.Popen
        with (
            mock.patch.object(disk.subprocess, "Popen", side_effect=real_popen) as popen,
            mock.patch.object(
                disk.tempfile,
                "TemporaryFile",
                side_effect=AssertionError("the probe must not use file targets"),
            ),
        ):
            observation, _, _ = self.run_fixture(
                stdout=disk.PROBE_EXPECTED_LISTING.encode()
            )
        self.assertEqual(observation["test_listed"], "yes")
        kwargs = popen.call_args.kwargs
        self.assertIs(kwargs["stdin"], subprocess.PIPE)
        self.assertIs(kwargs["stdout"], subprocess.PIPE)
        self.assertIs(kwargs["stderr"], subprocess.PIPE)
        self.assertTrue(kwargs["start_new_session"])
        self.assertTrue(kwargs["close_fds"])

    def test_stdin_is_empty_and_process_is_cleaned_up_after_timeout(self):
        script = (
            "import os, stat, sys; "
            "sys.exit(0 if stat.S_ISFIFO(os.fstat(0).st_mode) "
            "and not sys.stdin.buffer.read() else 1)"
        )
        observation = disk._run_confined_probe(
            [sys.executable, "-c", script],
            env={"PATH": "/usr/bin:/bin"},
            cwd=str(self.root),
            work_dir=self.root,
            check_snapshot=mock.Mock(),
            check_postcondition=mock.Mock(),
        )
        self.assertEqual(observation["termination"], "exit:0")

        process = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        disk._stop_probe_process(process)
        self.assertIsNotNone(process.poll())

    def test_exact_listing_runs_independent_snapshot_and_postcondition(self):
        observation, snapshot, postcondition = self.run_fixture(
            stdout=disk.PROBE_EXPECTED_LISTING.encode()
        )
        self.assertEqual(
            observation,
            {
                "termination": "exit:0",
                "test_listed": "yes",
                "snapshot_match": "yes",
                "postcondition": "verified",
            },
        )
        snapshot.assert_called_once_with()
        postcondition.assert_called_once_with()

    def test_abort_is_reported_without_child_output_or_paths(self):
        observation, snapshot, postcondition = self.run_fixture(
            stdout=b"\xffprivate stdout\n",
            stderr=b"/private/libc stderr\n",
            returncode=-15,
        )
        self.assertEqual(observation["termination"], "signal:15")
        self.assertEqual(observation["test_listed"], "no")
        self.assertEqual(observation["snapshot_match"], "yes")
        self.assertEqual(observation["postcondition"], "verified")
        message = disk._format_probe_diagnostic(observation)
        for private in ("/private", "libc", "stdout", "stderr"):
            self.assertNotIn(private, message)
        snapshot.assert_called_once_with()
        postcondition.assert_called_once_with()

    def test_timeout_and_snapshot_failure_do_not_check_postcondition(self):
        observation, snapshot, postcondition = self.run_fixture(
            timeout=True, snapshot=disk.GuardFailed("/private/snapshot")
        )
        self.assertEqual(observation["termination"], "timeout")
        self.assertEqual(observation["test_listed"], "no")
        self.assertEqual(observation["snapshot_match"], "no")
        self.assertEqual(observation["postcondition"], "not-checked")
        snapshot.assert_called_once_with()
        postcondition.assert_not_called()

    def test_postcondition_failure_is_reported_without_verifier_details(self):
        observation, snapshot, postcondition = self.run_fixture(
            stdout=disk.PROBE_EXPECTED_LISTING.encode(),
            postcondition=disk.GuardFailed("/private/state"),
        )
        self.assertEqual(observation["snapshot_match"], "yes")
        self.assertEqual(observation["postcondition"], "not-verified")
        snapshot.assert_called_once_with()
        postcondition.assert_called_once_with()

    def test_overflow_after_exact_prefix_is_never_a_listing(self):
        listing = disk.PROBE_EXPECTED_LISTING.encode()
        oversized = b"x" * (len(listing) + 1)
        popen = subprocess.Popen

        def exited_child(*args, **kwargs):
            process = popen(*args, **kwargs)
            # Keep output below the kernel pipe capacity but above the probe cap.
            self.assertEqual(process.wait(timeout=5), 0)
            return process

        for pipe, output in (
            ("stdout", {"stdout": listing + b"x"}),
            ("stderr", {"stdout": listing, "stderr": oversized}),
        ):
            with (
                self.subTest(pipe=pipe),
                mock.patch.object(disk, "MAX_PROBE_OUTPUT_BYTES", len(listing)),
                mock.patch.object(disk, "PROBE_PIPE_READ_BYTES", len(listing)),
                mock.patch.object(subprocess, "Popen", side_effect=exited_child),
            ):
                observation, snapshot, postcondition = self.run_fixture(**output)
                self.assertEqual(observation["termination"], "overflow")
                self.assertEqual(observation["test_listed"], "no")
                self.assertNotIn("x" * 16, disk._format_probe_diagnostic(observation))
                snapshot.assert_called_once_with()
                postcondition.assert_called_once_with()

    def test_read_errors_after_exact_prefix_are_never_eof(self):
        listing = disk.PROBE_EXPECTED_LISTING.encode()
        read = disk.os.read
        for error in (OSError, BlockingIOError):
            with self.subTest(error=error.__name__):
                def fail_on_eof(fd, size):
                    chunk = read(fd, size)
                    if size == disk.PROBE_PIPE_READ_BYTES and not chunk:
                        raise error("private read detail")
                    return chunk

                with mock.patch.object(disk.os, "read", side_effect=fail_on_eof):
                    observation, _, _ = self.run_fixture(stdout=listing)
                self.assertEqual(observation["termination"], "pipe-error")
                self.assertEqual(observation["test_listed"], "no")

    def test_group_cleanup_error_refuses_an_exact_listing(self):
        with mock.patch.object(disk.os, "killpg", side_effect=PermissionError("private group")):
            observation, snapshot, postcondition = self.run_fixture(
                stdout=disk.PROBE_EXPECTED_LISTING.encode()
            )
        self.assertEqual(observation["termination"], "cleanup-error")
        self.assertEqual(observation["test_listed"], "no")
        snapshot.assert_called_once_with()
        postcondition.assert_called_once_with()

    def test_final_reap_error_is_not_silenced(self):
        wait = subprocess.Popen.wait

        def fail_cleanup_wait(process, *, timeout):
            if timeout == disk.PROBE_STOP_TIMEOUT_SECONDS:
                raise subprocess.TimeoutExpired("private process", timeout)
            return wait(process, timeout=timeout)

        with mock.patch.object(subprocess.Popen, "wait", fail_cleanup_wait):
            observation, _, _ = self.run_fixture(stdout=disk.PROBE_EXPECTED_LISTING.encode())
        self.assertEqual(observation["termination"], "cleanup-error")
        self.assertEqual(observation["test_listed"], "no")


class ProbePostconditionTests(unittest.TestCase):
    def prepare(self):
        manifest = disk.load_manifest()
        paths = disk._prepare_tree(manifest)
        self.addCleanup(shutil.rmtree, paths["base"], ignore_errors=True)
        source_root = Path(
            tempfile.mkdtemp(
                prefix="alloto-d-probe-source-", dir=isolation.DEFAULT_PARENT
            )
        )
        self.addCleanup(shutil.rmtree, source_root, ignore_errors=True)
        source = source_root / "workload"
        source.write_bytes(b"synthetic probe executable")
        source.chmod(0o755)
        sealed = disk.seal_workload(source, paths["scratch"], manifest)
        sealed_path = paths["scratch"] / manifest["workload"]["sealed"]
        return paths, sealed, sealed_path

    def test_accepts_the_sealed_empty_fixture_tree(self):
        paths, sealed, sealed_path = self.prepare()
        disk.verify_probe_postcondition(paths, sealed, sealed_path)

    def test_probe_snapshot_fails_closed_on_a_traversal_error(self):
        root = Path(tempfile.mkdtemp(prefix="alloto-d-probe-snapshot-")).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        nested = root / "nested"
        nested.mkdir()
        iterdir = Path.iterdir

        def broken_iterdir(path):
            if path == nested:
                raise PermissionError("private traversal detail")
            return iterdir(path)

        with mock.patch.object(Path, "iterdir", broken_iterdir):
            with self.assertRaises(disk.GuardFailed) as caught:
                disk._probe_snapshot([root])
        self.assertNotIn("private traversal detail", str(caught.exception))

    def test_probe_snapshot_visits_descendants_even_if_walk_skips_them(self):
        root = Path(tempfile.mkdtemp(prefix="alloto-d-probe-snapshot-")).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        nested = root / "nested"
        nested.mkdir()
        leaf = nested / "leaf"
        leaf.write_bytes(b"synthetic bytes")

        # os.walk can classify a directory as a file without calling onerror.
        with mock.patch.object(disk.hosted.os, "walk", return_value=[(root, [], [nested.name])]):
            strict = disk._probe_snapshot([root])
            ordinary = disk.hosted.snapshot([root])
        self.assertEqual([entry[0] for entry in strict], [str(root), str(nested), str(leaf)])
        self.assertEqual([entry[0] for entry in ordinary], [str(root), str(nested)])

    def test_probe_snapshot_refuses_a_descendant_lstat_error(self):
        root = Path(tempfile.mkdtemp(prefix="alloto-d-probe-snapshot-")).resolve()
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        leaf = root / "leaf"
        leaf.touch()
        lstat = Path.lstat

        def broken_lstat(path):
            if path == leaf:
                raise FileNotFoundError("private stat detail")
            return lstat(path)

        with mock.patch.object(Path, "lstat", broken_lstat):
            with self.assertRaises(disk.GuardFailed):
                disk._probe_snapshot([root])

    def test_refuses_a_fixture_or_state_write(self):
        for relative in ("config_file", "state_file", "sequence"):
            paths, sealed, sealed_path = self.prepare()
            with self.subTest(relative=relative):
                isolation._write_private(paths[relative], b"probe write")
                with self.assertRaises(disk.GuardFailed):
                    disk.verify_probe_postcondition(paths, sealed, sealed_path)

    def test_refuses_a_changed_control_or_sealed_artifact(self):
        paths, sealed, sealed_path = self.prepare()
        paths["read_control"].write_bytes(b"changed control\n")
        paths["read_control"].chmod(0o600)
        with self.assertRaises(disk.GuardFailed):
            disk.verify_probe_postcondition(paths, sealed, sealed_path)

        paths, sealed, sealed_path = self.prepare()
        sealed_path.chmod(0o700)
        with self.assertRaises(disk.GuardFailed):
            disk.verify_probe_postcondition(paths, sealed, sealed_path)


class ProbeStartupTests(unittest.TestCase):
    def prepare(self):
        manifest = disk.load_manifest()
        paths = disk._prepare_tree(manifest)
        self.addCleanup(shutil.rmtree, paths["base"], ignore_errors=True)
        source_root = Path(
            tempfile.mkdtemp(
                prefix="alloto-d-probe-source-", dir=isolation.DEFAULT_PARENT
            )
        )
        self.addCleanup(shutil.rmtree, source_root, ignore_errors=True)
        source = source_root / "workload"
        source.write_bytes(b"synthetic probe executable")
        source.chmod(0o755)
        sealed = disk.seal_workload(source, paths["scratch"], manifest)
        sealed_path = paths["scratch"] / manifest["workload"]["sealed"]
        return manifest, paths, sealed, sealed_path

    def test_probe_uses_only_the_list_selection_and_never_writes_the_fixture(self):
        manifest, paths, sealed, sealed_path = self.prepare()
        captured = {}

        def fake_run(command, *, env, cwd, work_dir, check_snapshot, check_postcondition):
            captured["command"] = command
            captured["env"] = env
            captured["cwd"] = cwd
            captured["profile"] = Path(command[2]).read_text(encoding="utf-8")
            check_snapshot()
            captured["fixture_entries"] = (
                list(paths["config_library"].iterdir()),
                list(paths["backup_root"].iterdir()),
            )
            check_postcondition()
            return {
                "termination": "exit:0",
                "test_listed": "yes",
                "snapshot_match": "yes",
                "postcondition": "verified",
            }

        setup = (
            {"evidence": {"rustc_sha256": "0" * 64}},
            {"features": ["d-disk-trial"], "artifact_bytes": 1},
            paths,
            sealed,
            sealed_path,
        )
        proof = {
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": "0" * 64,
            "fixture_sha256": "0" * 64,
            "checks": {},
        }
        with (
            mock.patch.object(disk, "require_disk_startup_probe"),
            mock.patch.object(disk, "load_toolchain"),
            mock.patch.object(disk, "_require_passed_boundary", return_value=proof),
            mock.patch.object(disk, "_stage_sealed_workload", return_value=setup),
            mock.patch.object(disk, "_run_confined_probe", side_effect=fake_run),
            mock.patch.object(disk, "_run_confined_workload") as disk_runner,
            mock.patch.object(disk, "verify_trial_state") as trial_state,
        ):
            report = disk.probe_startup()

        disk_runner.assert_not_called()
        trial_state.assert_not_called()
        self.assertEqual(captured["command"][4:], ["--list", "--exact", disk.TEST_NAME])
        self.assertNotIn("--nocapture", captured["command"])
        self.assertNotIn("--test-threads=1", captured["command"])
        for forbidden in (
            "ALLOTO_D_CLAUDE_DISK_TRIAL",
            "ALLOTO_D_CLAUDE_DISK_LOOPBACK_PORT",
            "ALLOTO_D_CLAUDE_DISK_PROBE",
        ):
            self.assertNotIn(forbidden, captured["env"])
        self.assertEqual(captured["fixture_entries"], ([], []))
        self.assertIn("(deny file-write*)", captured["profile"])
        self.assertNotIn("(allow file-write", captured["profile"])
        self.assertIn("(deny network*)", captured["profile"])
        self.assertEqual(report["mode"], "startup-probe")
        self.assertTrue(report["diagnostic_only"])
        self.assertFalse(report["candidate_execution"])
        self.assertFalse(report["write_suite"])
        self.assertFalse(report["test_body_executed"])
        self.assertFalse(report["fixture_writes"])
        self.assertEqual(report["command_args"], ["--list", "--exact", disk.TEST_NAME])
        self.assertEqual(report["termination"], "exit:0")
        self.assertEqual(report["test_listed"], "yes")
        self.assertEqual(report["snapshot_match"], "yes")
        self.assertEqual(report["postcondition"], "verified")

    def test_nested_setup_errors_use_fixed_sanitized_codes(self):
        proof = {
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": "0" * 64,
            "fixture_sha256": "0" * 64,
            "checks": {},
        }
        with (
            mock.patch.object(disk, "require_disk_startup_probe"),
            mock.patch.object(disk, "load_toolchain"),
            mock.patch.object(disk, "_require_passed_boundary", return_value=proof),
            mock.patch.object(
                disk,
                "_stage_sealed_workload",
                side_effect=RuntimeError("/private/toolchain output"),
            ),
            self.assertRaises(disk.GuardFailed) as caught,
        ):
            disk.probe_startup()
        message = str(caught.exception)
        self.assertIn("termination=setup-error; phase=stage", message)
        for private in ("/private", "toolchain output", "stdout", "stderr"):
            self.assertNotIn(private, message)

    def test_boundary_unavailable_is_redacted_at_the_cli(self):
        stderr = io.StringIO()
        with (
            mock.patch.object(disk, "require_disk_startup_probe"),
            mock.patch.object(isolation, "prove_boundary", side_effect=disk.IsolationUnavailable(
                "/private/backend detail"
            )),
            mock.patch.object(disk, "load_toolchain") as load_toolchain,
            contextlib.redirect_stderr(stderr),
        ):
            self.assertEqual(disk.main(["--probe-startup"]), disk.EXIT_ISOLATION_UNAVAILABLE)
        load_toolchain.assert_not_called()
        self.assertEqual(stderr.getvalue(), (
            "REFUSED: the fixed D startup probe failed: termination=setup-error; phase=boundary\n"
        ))

    def test_probe_failure_reports_only_bounded_fields(self):
        manifest, paths, sealed, sealed_path = self.prepare()
        setup = (
            {"evidence": {"rustc_sha256": "0" * 64}},
            {"features": ["d-disk-trial"], "artifact_bytes": 1},
            paths,
            sealed,
            sealed_path,
        )
        proof = {
            "status": "passed",
            "candidate_execution": False,
            "write_suite": False,
            "manifest_sha256": "0" * 64,
            "fixture_sha256": "0" * 64,
            "checks": {},
        }
        failure = {
            "termination": "signal:6",
            "test_listed": "no",
            "snapshot_match": "yes",
            "postcondition": "verified",
        }
        with (
            mock.patch.object(disk, "require_disk_startup_probe"),
            mock.patch.object(disk, "load_toolchain"),
            mock.patch.object(disk, "_require_passed_boundary", return_value=proof),
            mock.patch.object(disk, "_stage_sealed_workload", return_value=setup),
            mock.patch.object(disk, "_run_confined_probe", return_value=failure),
            self.assertRaises(disk.GuardFailed) as caught,
        ):
            disk.probe_startup()
        message = str(caught.exception)
        self.assertIn("phase=listing", message)
        self.assertIn("termination=signal:6", message)
        self.assertIn("test_listed=no", message)
        self.assertIn("snapshot_match=yes", message)
        self.assertIn("postcondition=verified", message)
        for private in ("/private", "/Users", "libc", "stdout", "stderr"):
            self.assertNotIn(private, message)

    def test_main_routes_probe_without_the_disk_round_trip(self):
        output = io.StringIO()
        with (
            mock.patch.object(disk, "probe_startup", return_value={"status": "passed"}) as probe,
            mock.patch.object(disk, "prove_disk_round_trip") as disk_run,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(disk.main(["--probe-startup"]), disk.EXIT_OK)
        probe.assert_called_once()
        disk_run.assert_not_called()
        self.assertEqual(json.loads(output.getvalue())["status"], "passed")


class BoundaryOrderTests(unittest.TestCase):
    def test_boundary_proof_runs_before_toolchain_or_workload(self):
        with (
            mock.patch.object(disk, "require_disk_trial"),
            mock.patch.object(
                isolation,
                "prove_boundary",
                side_effect=disk.GuardFailed("synthetic boundary failure"),
            ),
            mock.patch.object(disk, "load_toolchain") as toolchain,
            mock.patch.object(disk, "install_verified_toolchain") as install,
            mock.patch.object(disk, "build_workload") as build,
        ):
            with self.assertRaises(disk.GuardFailed):
                disk.prove_disk_round_trip()
        toolchain.assert_not_called()
        install.assert_not_called()
        build.assert_not_called()

    def test_a_non_passed_boundary_proof_blocks_the_workload(self):
        with (
            mock.patch.object(disk, "require_disk_trial"),
            mock.patch.object(
                isolation,
                "prove_boundary",
                return_value={"status": "refused"},
            ),
            mock.patch.object(disk, "load_toolchain") as toolchain,
            mock.patch.object(disk, "install_verified_toolchain") as install,
        ):
            with self.assertRaises(disk.GuardFailed):
                disk.prove_disk_round_trip()
        toolchain.assert_not_called()
        install.assert_not_called()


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

    def test_probe_startup_refuses_without_the_exact_hosted_trial(self):
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                disk.main(
                    ["--probe-startup"],
                    environ={},
                    platform="darwin",
                    euid=501,
                ),
                disk.EXIT_ISOLATION_UNAVAILABLE,
            )
        self.assertIn("termination=setup-error; phase=guard", stderr.getvalue())

    def test_probe_startup_requires_the_explicit_probe_opt_in(self):
        env = {
            "GITHUB_ACTIONS": "true",
            "RUNNER_ENVIRONMENT": "github-hosted",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "ALLOTO_D_CLAUDE_ISOLATION_TRIAL": "1",
            "ALLOTO_D_CLAUDE_DISK_TRIAL": "1",
        }
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            self.assertEqual(
                disk.main(
                    ["--probe-startup"], environ=env, platform="darwin", euid=501
                ),
                disk.EXIT_ISOLATION_UNAVAILABLE,
            )
        self.assertIn("termination=setup-error; phase=guard", stderr.getvalue())

    def test_probe_and_disk_modes_are_mutually_exclusive(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                disk.main(["--prove-disk-round-trip", "--probe-startup"])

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
    def test_prepare_tree_creates_the_private_controls(self):
        manifest = disk.load_manifest()
        paths = disk._prepare_tree(manifest)
        try:
            self.assertEqual(paths["base"].parent, Path("/private/var/tmp"))
            self.assertFalse(paths["read_control"].is_relative_to(paths["scratch"]))
            self.assertEqual(disk.verify_live_read_control(paths), disk.READ_CONTROL_BYTES)
            self.assertEqual(list(paths["config_library"].iterdir()), [])
            self.assertEqual(list(paths["backup_root"].iterdir()), [])
            self.assertEqual(list(paths["sealed_dir"].iterdir()), [])
            self.assertEqual(
                stat.S_IMODE(paths["read_control"].stat().st_mode), 0o600
            )
            self.assertEqual(stat.S_IMODE(paths["read_control_dir"].stat().st_mode), 0o700)
            for relative in manifest["protected"]["home_canaries"]:
                canary = paths["home"] / relative
                self.assertEqual(stat.S_IMODE(canary.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(paths["home"].stat().st_mode), 0o700)
        finally:
            shutil.rmtree(paths["base"], ignore_errors=True)

    def test_unsandboxed_control_must_be_live_private_and_exact(self):
        paths = disk._prepare_tree(disk.load_manifest())
        self.addCleanup(shutil.rmtree, paths["base"], ignore_errors=True)
        control = paths["read_control"]
        control.chmod(0o644)
        with self.assertRaises(disk.GuardFailed):
            disk.verify_live_read_control(paths)
        control.chmod(0o600)
        control.write_bytes(b"wrong synthetic bytes\n")
        with self.assertRaises(disk.GuardFailed):
            disk.verify_live_read_control(paths)
        control.unlink()
        with self.assertRaises(FileNotFoundError):
            disk.verify_live_read_control(paths)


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
            "d_claude_disk_trial.py --prove-disk-round-trip",
        ):
            self.assertLess(
                self.active.index("Verify exact checked-out HEAD"),
                self.active.index(later),
            )

    def test_uses_no_mutable_toolchain_action_or_separate_build_step(self):
        for forbidden in (
            "dtolnay",
            "rust-toolchain@",
            "actions-rs",
            "cargo test",
            "CARGO_TARGET_DIR",
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("d1_toolchain_preflight.py", self.active)

    def test_trial_step_sets_both_fixed_environment_opt_ins(self):
        self.assertIn('ALLOTO_D_CLAUDE_ISOLATION_TRIAL: "1"', self.active)
        self.assertIn('ALLOTO_D_CLAUDE_DISK_TRIAL: "1"', self.active)
        self.assertIn("d_claude_disk_trial.py --check-manifest", self.active)

    def test_probe_check_name_is_distinct_from_the_disk_round_trip(self):
        self.assertIn(
            "D Claude-3p real-disk round trip (main only)", self.active
        )
        self.assertIn(
            "D Claude-3p sealed startup probe (diagnostic only)", self.active
        )
        name_line = next(
            line for line in self.active.splitlines() if line.strip().startswith("name: ${{")
        )
        self.assertIn("inputs.probe_startup", name_line)
        self.assertIn("&&", name_line)
        self.assertIn("||", name_line)

    def test_dispatch_has_only_the_explicit_diagnostic_input_and_no_write_permissions(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertIn("inputs:\n      probe_startup:", self.active)
        self.assertIn("required: false", self.active)
        self.assertIn("type: boolean", self.active)
        self.assertIn("default: false", self.active)
        for forbidden in (
            "pull_request:",
            "pull_request_target:",
            "push:",
            "schedule:",
            "secrets.",
            "contents: write",
            "sudo",
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("contents: read", self.active)
        self.assertIn("timeout-minutes: 60", self.active)

    def test_probe_step_is_explicit_and_mutually_exclusive_with_the_disk_run(self):
        probe_step = self.active.split(
            "- name: Probe the sealed libtest startup", 1
        )[1].split("- name:", 1)[0]
        self.assertIn("if: ${{ inputs.probe_startup }}", probe_step)
        for required in (
            'ALLOTO_D_CLAUDE_ISOLATION_TRIAL: "1"',
            'ALLOTO_D_CLAUDE_DISK_TRIAL: "1"',
            'ALLOTO_D_CLAUDE_DISK_PROBE: "1"',
            "--probe-startup",
        ):
            self.assertIn(required, probe_step)
        self.assertNotIn("--prove-disk-round-trip", probe_step)
        self.assertNotIn("--check-manifest", probe_step)

        disk_step = self.active.split(
            "- name: Prove the boundary, install #40 pins, build, seal and round trip",
            1,
        )[1]
        self.assertIn("if: ${{ !inputs.probe_startup }}", disk_step)
        self.assertIn("--prove-disk-round-trip", disk_step)
        self.assertIn("--check-manifest", disk_step)
        self.assertNotIn("--probe-startup", disk_step)
        self.assertNotIn("ALLOTO_D_CLAUDE_DISK_PROBE", disk_step)


class DocumentationTests(unittest.TestCase):
    def test_documentation_is_explicit_about_the_limits(self):
        text = (HERE / "d_claude_disk_trial.md").read_text(encoding="utf-8")
        for phrase in (
            "fixture-owned exclusivity",
            "not a native compare-and-swap",
            "does not authorise a D write suite",
            "real Claude profile",
            "not dispatched by this branch",
            "D write-suite execution",
            "read allowlist",
            "sealed",
            "#40",
            "Diagnostic-only startup probe",
            "--probe-startup",
            "probe_startup",
            "test_listed",
            "snapshot_match",
            "never chains into the disk",
            "Raw stdout",
        ):
            self.assertIn(phrase, text)


if __name__ == "__main__":
    unittest.main()
