"""Synthetic tests for the Round 4 A first-slice toolchain preflight.

These tests do not download or install the Rust archive, do not run
`sandbox-exec`, do not create accounts, and do not execute candidate code.
They check the reviewed pins, synthetic archives and installed trees, the
example fixture, and the workflow contract with a stub.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
REVIEWED_MODULE_SHA256 = (
    "adc9806c765f292115b0210803e303c148378954e2be6a0fefbb37b24651f990"
)


def load_module(name: str, path: Path):
    data = path.read_bytes()
    actual = hashlib.sha256(data).hexdigest()
    if actual != REVIEWED_MODULE_SHA256:
        raise AssertionError(f"pinned module bytes changed: {path.name}")
    module = types.ModuleType(name)
    module.__file__ = str(path)
    module.__package__ = ""
    sys.modules[name] = module
    code = compile(data, str(path), "exec")
    exec(code, module.__dict__)
    return module


preflight = load_module(
    "d1_toolchain_preflight", HERE / "d1_toolchain_preflight.py"
)


class PinTests(unittest.TestCase):
    def test_reviewed_pins_are_exact_and_carried_from_36(self):
        self.assertEqual(preflight.RUST_VERSION, "1.100.1")
        self.assertEqual(
            preflight.HOST_TRIPLE, "aarch64-apple-darwin"
        )
        self.assertEqual(
            preflight.RUSTC_COMMIT,
            "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf",
        )
        self.assertEqual(
            preflight.CARGO_COMMIT,
            "3acc79c0c841844675bc53a605922dbfc441e750",
        )
        self.assertIn("/dist/2026-11-27/rust-1.100.1-", preflight.RUST_ARCHIVE_URL)
        self.assertEqual(len(preflight.RUST_CHANNEL_SHA256), 64)
        self.assertEqual(len(preflight.RUST_ARCHIVE_SHA256), 64)
        self.assertEqual(
            preflight.REQUIRED_COMPONENTS,
            ("rustc", "rust-std-aarch64-apple-darwin", "cargo"),
        )

    def test_example_fixture_hashes_and_dependency_free_lock(self):
        fixture = HERE / "fixtures" / "toolchain-example"
        for relative, expected in preflight.EXAMPLE_FILES.items():
            self.assertEqual(preflight.sha256_file(fixture / relative), expected)
        self.assertNotIn(
            "[dependencies]",
            (fixture / "Cargo.toml").read_text(encoding="utf-8"),
        )
        lock = (fixture / "Cargo.lock").read_text(encoding="utf-8")
        self.assertEqual(lock.count("[[package]]"), 1)
        self.assertNotIn("dependencies =", lock)
        self.assertNotIn("source =", lock)
        self.assertNotIn("checksum =", lock)


class LaunchTests(unittest.TestCase):
    def environ(self, **overrides) -> dict[str, str]:
        document = {
            "GITHUB_ACTIONS": "true",
            "GITHUB_EVENT_NAME": "workflow_dispatch",
            "GITHUB_REPOSITORY": "alloto-ai/alloto-desktop",
            "GITHUB_REF": "refs/heads/main",
            "GITHUB_WORKFLOW_REF": (
                "alloto-ai/alloto-desktop/.github/workflows/"
                "d1-toolchain-preflight.yml@refs/heads/main"
            ),
            "GITHUB_SHA": "a" * 64,
            "RUNNER_ENVIRONMENT": "github-hosted",
            "RUNNER_OS": "macOS",
            "RUNNER_ARCH": "ARM64",
        }
        document.update(overrides)
        return document

    def validate(self, **overrides):
        return preflight.validate_launch(
            self.environ(**overrides),
            system="Darwin",
            machine="arm64",
            euid=501,
        )

    def test_exact_official_main_only_hosted_launch_is_accepted(self):
        provenance = self.validate()
        self.assertEqual(provenance["github_sha"], "a" * 64)
        self.assertEqual(provenance["workflow_ref"], preflight.WORKFLOW_REF)
        self.assertIsNone(provenance["candidate_sha"])
        self.assertFalse(provenance["candidate_code_executed"])

    def test_wrong_platform_arch_user_ref_repo_event_or_sha_is_refused(self):
        for overrides in (
            {"system": "Linux"},
            {"machine": "x86_64"},
            {"euid": 0},
        ):
            kwargs = {"system": "Darwin", "machine": "arm64", "euid": 501}
            kwargs.update(overrides)
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.PreflightError):
                    preflight.validate_launch(self.environ(), **kwargs)
        for overrides in (
            {"GITHUB_EVENT_NAME": "push"},
            {"GITHUB_REF": "refs/heads/feature"},
            {"GITHUB_REPOSITORY": "other/repo"},
            {"GITHUB_ACTIONS": "false"},
            {"GITHUB_WORKFLOW_REF": "other/repo/workflow.yml@refs/heads/main"},
            {"GITHUB_SHA": "a" * 40},
            {"GITHUB_SHA": "short"},
            {"RUNNER_ENVIRONMENT": "self-hosted"},
            {"RUNNER_OS": "Linux"},
            {"RUNNER_ARCH": "X64"},
        ):
            with self.subTest(overrides=overrides):
                with self.assertRaises(preflight.PreflightError):
                    self.validate(**overrides)


class ChannelTests(unittest.TestCase):
    def manifest(self, *, version: str | None = None,
                 archive_hash: str | None = None) -> str:
        version = version or 'version = "1.100.1 (20ddd0171 2026-11-25)"'
        archive_hash = archive_hash or preflight.RUST_ARCHIVE_SHA256
        return (
            'manifest-version = "2"\n'
            "[pkg.rust]\n"
            f"{version}\n"
            f'git_commit_hash = "{preflight.RUSTC_COMMIT}"\n'
            "\n"
            f"[pkg.rust.target.{preflight.HOST_TRIPLE}]\n"
            "available = true\n"
            f'xz_url = "{preflight.RUST_ARCHIVE_URL}"\n'
            f'xz_hash = "{archive_hash}"\n'
            "\n"
            "[other]\n"
        )

    def test_reviewed_channel_metadata_is_accepted(self):
        info = preflight.verify_channel_metadata(self.manifest())
        self.assertEqual(info["version"], preflight.RUST_VERSION)
        self.assertEqual(info["archive_sha256"], preflight.RUST_ARCHIVE_SHA256)

    def test_wrong_version_or_archive_hash_is_refused(self):
        for text in (
            self.manifest(version='version = "1.100.0 (deadbeef 2026-01-01)"'),
            self.manifest(archive_hash="0" * 64),
        ):
            with self.subTest(text=text[:60]):
                with self.assertRaises(preflight.PreflightError):
                    preflight.verify_channel_metadata(text)


class ArchiveTests(unittest.TestCase):
    top = f"rust-{preflight.RUST_VERSION}-{preflight.HOST_TRIPLE}"

    def payloads(self) -> dict:
        host = preflight.HOST_TRIPLE
        return {
            "install.sh": b"#!/usr/bin/env bash\necho installer\n",
            "components": (
                "\n".join(
                    ["rustc", f"rust-std-{host}", "cargo", "rust-docs"]
                )
                + "\n"
            ).encode(),
            "rust-installer-version": b"3\n",
            "rustc/manifest.in": b"file:bin/rustc\nfile:lib/libLLVM.dylib\n",
            "rustc/bin/rustc": b"synthetic-rustc",
            "rustc/lib/libLLVM.dylib": b"synthetic-llvm",
            "cargo/manifest.in": b"file:bin/cargo\n",
            "cargo/bin/cargo": b"synthetic-cargo",
            f"rust-std-{host}/manifest.in": (
                f"file:lib/rustlib/{host}/lib/libstd.rlib\n"
            ).encode(),
            f"rust-std-{host}/lib/rustlib/{host}/lib/libstd.rlib": b"synthetic-std",
        }

    def expected_files(self) -> dict:
        host = preflight.HOST_TRIPLE
        return {
            "bin/rustc": hashlib.sha256(b"synthetic-rustc").hexdigest(),
            "lib/libLLVM.dylib": hashlib.sha256(b"synthetic-llvm").hexdigest(),
            "bin/cargo": hashlib.sha256(b"synthetic-cargo").hexdigest(),
            f"lib/rustlib/{host}/lib/libstd.rlib": hashlib.sha256(
                b"synthetic-std"
            ).hexdigest(),
        }

    def make_archive(self, path: Path, *, unsafe: bool = False,
                     symlink: bool = False, drop: str | None = None) -> dict:
        payloads = self.payloads()
        if drop is not None:
            payloads.pop(drop, None)
        with tarfile.open(path, "w:xz") as bundle:
            for relative, payload in payloads.items():
                info = tarfile.TarInfo(f"{self.top}/{relative}")
                info.size = len(payload)
                info.mode = 0o755 if relative.endswith("install.sh") else 0o644
                bundle.addfile(info, io.BytesIO(payload))
            if unsafe:
                info = tarfile.TarInfo(f"{self.top}/../escape")
                info.size = 0
                bundle.addfile(info, io.BytesIO(b""))
            if symlink:
                info = tarfile.TarInfo(f"{self.top}/rustc/bin/link")
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                bundle.addfile(info)
        return payloads

    def installed_tree(self, root: Path, *, component_lines: list[str] | None = None) -> Path:
        host = preflight.HOST_TRIPLE
        toolchain = root / "toolchain"
        files = {
            "bin/rustc": b"synthetic-rustc",
            "lib/libLLVM.dylib": b"synthetic-llvm",
            "bin/cargo": b"synthetic-cargo",
            f"lib/rustlib/{host}/lib/libstd.rlib": b"synthetic-std",
        }
        for relative, payload in files.items():
            path = toolchain / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(payload)
        components = toolchain / "lib" / "rustlib" / "components"
        components.parent.mkdir(parents=True, exist_ok=True)
        components.write_text(
            "\n".join(component_lines or list(preflight.REQUIRED_COMPONENTS)) + "\n",
            encoding="utf-8",
        )
        return toolchain

    def test_setup_layout_then_extraction_flow(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            extract_root = preflight.prepare_temp_layout(root)
            self.assertFalse(extract_root.exists())
            archive = root / "rust.tar.xz"
            self.make_archive(archive)
            metadata = preflight.archive_metadata(archive)
            preflight.extract_selected(
                archive, destination=extract_root, metadata=metadata
            )
            self.assertTrue((extract_root / metadata["top"] / "install.sh").is_file())

    def test_archive_metadata_and_selected_extraction(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            archive = root / "rust.tar.xz"
            self.make_archive(archive)
            metadata = preflight.archive_metadata(archive)
            self.assertEqual(metadata["expected_files"], self.expected_files())
            self.assertEqual(metadata["expected_file_count"], 4)
            self.assertEqual(
                metadata["expected_tree_sha256"],
                preflight.tree_sha256(self.expected_files()),
            )
            self.assertEqual(
                metadata["binary_sha256"],
                {
                    "rustc": self.expected_files()["bin/rustc"],
                    "cargo": self.expected_files()["bin/cargo"],
                },
            )
            self.assertEqual(metadata["installer_version"], "3")
            destination = root / "dist"
            preflight.extract_selected(
                archive, destination=destination, metadata=metadata
            )
            top = destination / metadata["top"]
            self.assertTrue((top / "install.sh").is_file())
            self.assertEqual(
                (top / "rustc" / "bin" / "rustc").read_bytes(),
                b"synthetic-rustc",
            )

    def test_unsafe_path_link_or_missing_component_is_refused(self):
        for kwargs in (
            {"unsafe": True},
            {"symlink": True},
            {"drop": "components"},
            {"drop": "rustc/manifest.in"},
            {"drop": "rustc/bin/rustc"},
            {"drop": f"rust-std-{preflight.HOST_TRIPLE}/lib/rustlib/{preflight.HOST_TRIPLE}/lib/libstd.rlib"},
        ):
            with self.subTest(kwargs=kwargs):
                with tempfile.TemporaryDirectory() as raw:
                    archive = Path(raw) / "rust.tar.xz"
                    self.make_archive(archive, **kwargs)
                    with self.assertRaises(preflight.PreflightError):
                        preflight.archive_metadata(archive)

    def test_installed_component_tree_is_verified_before_execution(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw).resolve()
            toolchain = self.installed_tree(root)
            rustlib = toolchain / "lib" / "rustlib"
            (rustlib / "manifest-rustc").write_text("file:bin/rustc\n")
            (rustlib / "rust-installer-version").write_text("3\n")
            installed = preflight.verify_installed_tree(
                toolchain,
                expected_files=self.expected_files(),
                required_components=preflight.REQUIRED_COMPONENTS,
            )
            self.assertEqual(installed["file_count"], 4)
            self.assertEqual(
                installed["tree_sha256"],
                preflight.tree_sha256(self.expected_files()),
            )
            self.assertEqual(
                installed["component_list"], list(preflight.REQUIRED_COMPONENTS)
            )

            (toolchain / "bin" / "extra").write_bytes(b"unexpected")
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_installed_tree(
                    toolchain,
                    expected_files=self.expected_files(),
                    required_components=preflight.REQUIRED_COMPONENTS,
                )
            (toolchain / "bin" / "extra").unlink()

            (toolchain / "lib" / "libLLVM.dylib").write_bytes(b"changed")
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_installed_tree(
                    toolchain,
                    expected_files=self.expected_files(),
                    required_components=preflight.REQUIRED_COMPONENTS,
                )
            (toolchain / "lib" / "libLLVM.dylib").write_bytes(b"synthetic-llvm")

            (toolchain / "lib" / "libLLVM.dylib").unlink()
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_installed_tree(
                    toolchain,
                    expected_files=self.expected_files(),
                    required_components=preflight.REQUIRED_COMPONENTS,
                )
            (toolchain / "lib" / "libLLVM.dylib").write_bytes(b"synthetic-llvm")

            bad_components = self.installed_tree(
                root / "bad",
                component_lines=[*preflight.REQUIRED_COMPONENTS, "rust-docs"],
            )
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_installed_tree(
                    bad_components,
                    expected_files=self.expected_files(),
                    required_components=preflight.REQUIRED_COMPONENTS,
                )

    def test_installed_paths_are_checked_before_any_file_open(self):
        host_dir = f"lib/rustlib/{preflight.HOST_TRIPLE}"
        for relative, kind in (
            ("..", "link"), (".", "link"), ("bin", "link"), ("bin/rustc", "link"),
            ("lib/rustlib", "link"), (host_dir, "link"), ("share/doc", "link"),
            ("lib/rustlib/components", "link"), ("lib/rustlib/manifest-rustc", "link"),
            (f"{host_dir}/bin", "link"), (f"{host_dir}/bin", "file"),
            ("bin/unexpected", "fifo"), ("bin/rustc", "hardlink"),
        ):
            with self.subTest(relative=relative, kind=kind), tempfile.TemporaryDirectory() as raw:
                root = Path(raw).resolve()
                toolchain = self.installed_tree(root / "install")
                doc = toolchain / "share/doc/readme"
                doc.parent.mkdir(parents=True)
                doc.write_bytes(b"synthetic-doc")
                expected = {
                    **self.expected_files(),
                    "share/doc/readme": hashlib.sha256(b"synthetic-doc").hexdigest(),
                }
                path = toolchain.parent if relative == ".." else toolchain / relative
                if kind == "fifo":
                    os.mkfifo(path)
                elif kind == "hardlink":
                    os.link(path, root / "fixture-link")
                elif kind == "file":
                    path.write_bytes(b"unexpected")
                else:
                    moved = root / "moved"
                    if path.exists():
                        path.rename(moved)
                    path.symlink_to(moved)

                real_open = os.open

                def directories_only(path, flags, *args, **kwargs):
                    self.assertTrue(flags & os.O_DIRECTORY, "opened an installed file")
                    return real_open(path, flags, *args, **kwargs)

                content_open = AssertionError("opened an installed file")
                with (
                    mock.patch.object(preflight, "open", side_effect=content_open, create=True),
                    mock.patch.object(Path, "open", side_effect=content_open),
                    mock.patch.object(os, "open", side_effect=directories_only),
                    self.assertRaises(preflight.PreflightError),
                ):
                    preflight.verify_installed_tree(
                        toolchain,
                        expected_files=expected,
                        required_components=preflight.REQUIRED_COMPONENTS,
                    )


class ExampleTests(unittest.TestCase):
    def test_verify_example_accepts_fixture_and_rejects_dependencies(self):
        with tempfile.TemporaryDirectory() as raw:
            example = Path(raw)
            fixture = HERE / "fixtures" / "toolchain-example"
            shutil.copytree(fixture, example, dirs_exist_ok=True)
            hashes = preflight.verify_example(example)
            self.assertEqual(hashes, preflight.EXAMPLE_FILES)
            manifest = example / "Cargo.toml"
            manifest.write_text(
                manifest.read_text(encoding="utf-8") + "\n[dependencies]\n",
                encoding="utf-8",
            )
            with self.assertRaises(preflight.PreflightError):
                preflight.verify_example(example)


class ProfileTests(unittest.TestCase):
    def test_profile_denies_network_and_writes_outside_temp(self):
        with tempfile.TemporaryDirectory() as raw:
            temp = Path(raw).resolve()
            profile = preflight.sandbox_profile(temp)
            self.assertIn("(deny network*)", profile)
            self.assertIn("(deny file-write*)", profile)
            self.assertIn(f'(allow file-write* (subpath "{temp}"))', profile)
            self.assertIn('(deny file-read* (subpath "/Users"))', profile)
            self.assertNotIn('(allow file-write* (subpath "/"))', profile)
            self.assertLess(
                profile.index("(allow default)"), profile.index("(deny file-write*)")
            )
            self.assertLess(
                profile.index("(deny file-write*)"),
                profile.index(f'(allow file-write* (subpath "{temp}"))'),
            )


class ReportTests(unittest.TestCase):
    def test_report_names_check_and_workflow_and_keeps_limits(self):
        report = preflight.new_report()
        self.assertEqual(report["name"], "d1-toolchain-preflight")
        self.assertEqual(report["workflow"], "d1-toolchain-preflight.yml")
        self.assertEqual(report["check"], "toolchain-preflight")
        self.assertEqual(report["status"], "running")
        self.assertTrue(any("dependency closure" in item for item in report["limits"]))
        self.assertTrue(any("cancellation" in item for item in report["limits"]))
        out = io.StringIO()
        with mock.patch("sys.stdout", out):
            preflight.finish(report)
        document = json.loads(out.getvalue())
        self.assertEqual(document["check"], "toolchain-preflight")
        self.assertEqual(document["status"], "running")


class RefusalTests(unittest.TestCase):
    def test_closed_launch_prints_refusal_without_file_work(self):
        out = io.StringIO()
        with (
            mock.patch("sys.stdout", out),
            mock.patch.object(preflight.tempfile, "mkdtemp") as mkdtemp,
            mock.patch.object(preflight, "download_pinned_file") as download,
        ):
            code = preflight.main(
                [], system="Linux", machine="x86_64", euid=0, environ={}
            )
        self.assertEqual(code, preflight.EXIT_FAILED)
        mkdtemp.assert_not_called()
        download.assert_not_called()
        document = json.loads(out.getvalue())
        self.assertEqual(document["status"], "failed")
        self.assertEqual(document["stage"], "launch")
        self.assertIn("macOS-only", document["reason"])

    def test_hidden_probe_has_no_result_path_or_general_output(self):
        text = (HERE / "d1_toolchain_preflight.py").read_text(encoding="utf-8")
        self.assertNotIn("--_result", text)
        self.assertNotIn("Path(result)", text)
        self.assertNotIn("--report", text)
        self.assertIn("print(f\"denied:{exc.errno}\")", text)
        self.assertIn("print(f\"error:{exc.errno}\")", text)

    def test_closed_port_is_an_error_not_a_permission_denial(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
            out = io.StringIO()
            with mock.patch("sys.stdout", out):
                code = preflight.connect_main(port)
        finally:
            probe.close()
        self.assertEqual(code, 4)
        self.assertTrue(out.getvalue().strip().startswith("error:"))


class NetworkControlTests(unittest.TestCase):
    def test_permission_denial_errno_requires_eperm_or_eacces(self):
        self.assertEqual(preflight.permission_denial_errno("denied:1"), 1)
        self.assertEqual(preflight.permission_denial_errno("denied:13"), 13)
        for text in ("denied:60", "denied:61", "error:1", "connected", ""):
            self.assertIsNone(preflight.permission_denial_errno(text))

    def network_report(self, denied_text: str = "denied:1\n") -> dict:
        report = preflight.new_report()
        control = {"port": 1234, "state": {"accepted": 0}, "connections": []}
        checked_calls = []
        process_calls = []

        def fake_checked(argv, **kwargs):
            checked_calls.append(kwargs["label"])
            control["state"]["accepted"] = len(checked_calls)
            return subprocess.CompletedProcess(argv, 0, "connected\n", "")

        def fake_process(argv, **kwargs):
            process_calls.append(argv)
            return subprocess.CompletedProcess(argv, 3, denied_text, "")

        with (
            mock.patch.object(preflight, "start_loopback",
                              return_value=(object(), object(), control)),
            mock.patch.object(preflight, "stop_loopback"),
            mock.patch.object(preflight, "run_checked", side_effect=fake_checked),
            mock.patch.object(preflight, "run_process", side_effect=fake_process),
        ):
            preflight.network_controls(
                temp=Path("/synthetic/temp"),
                profile=Path("/synthetic/profile"),
                harness=Path("/synthetic/harness.py"),
                report=report,
            )
        self.assertEqual(len(checked_calls), 2)
        self.assertEqual(len(process_calls), 1)
        self.assertEqual(report["network"]["negative_errno"], 1)
        self.assertEqual(report["network"]["accepted_connections"], 2)
        self.assertTrue(report["network"]["same_listener_live"])
        self.assertTrue(report["checks"]["network_listener_live"])
        return report

    def test_network_control_requires_second_live_positive(self):
        self.network_report()

    def test_network_control_rejects_timeout_or_refusal(self):
        for denied_text in ("error:60\n", "error:61\n", "denied:60\n"):
            with self.subTest(denied_text=denied_text):
                with self.assertRaises(preflight.PreflightError):
                    self.network_report(denied_text)

class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.path = REPO_ROOT / ".github" / "workflows" / "d1-toolchain-preflight.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.active = "\n".join(
            line for line in self.text.splitlines()
            if not line.lstrip().startswith("#")
        )

    def test_workflow_is_input_free_manual_main_only(self):
        self.assertIn("workflow_dispatch:", self.active)
        self.assertNotIn("inputs:", self.active)
        for forbidden in (
            "pull_request:", "pull_request_target:", "push:", "schedule:"
        ):
            self.assertNotIn(forbidden, self.active)
        self.assertIn("github.repository == 'alloto-ai/alloto-desktop'", self.active)
        self.assertIn("github.ref == 'refs/heads/main'", self.active)
        self.assertIn("github.event_name == 'workflow_dispatch'", self.active)

    def test_exact_shell_guard_precedes_pinned_checkout(self):
        guard = self.active.index("name: Validate exact dispatch")
        action = self.active.index("uses: actions/checkout")
        self.assertLess(guard, action)
        run_start = self.active.index("run: |", guard)
        run_end = self.active.index("\n      - name:", run_start)
        run_block = self.active[run_start:run_end]
        self.assertNotIn("${{", run_block)
        self.assertIn('[[ "$EVENT_NAME" == "workflow_dispatch" ]]', run_block)
        self.assertIn('[[ "$REPOSITORY" == "alloto-ai/alloto-desktop" ]]', run_block)
        self.assertIn('[[ "$REF" == "refs/heads/main" ]]', run_block)
        self.assertIn(
            '[[ "$WORKFLOW_REF" == "alloto-ai/alloto-desktop/.github/workflows/d1-toolchain-preflight.yml@refs/heads/main" ]]',
            run_block,
        )
        self.assertIn('[[ "$SHA" =~ ^[0-9a-f]{64}$ ]]', run_block)
        self.assertIn("WORKFLOW_REF: ${{ github.workflow_ref }}", self.active)
        self.assertIn("ref: ${{ github.sha }}", self.active)
        self.assertIn("name: Bind checkout to dispatch SHA", self.active)
        self.assertIn('[[ "$(git rev-parse HEAD)" == "$SHA" ]]', self.active)

    def test_workflow_uses_pinned_read_only_runner_without_privilege(self):
        self.assertIn("runs-on: macos-15", self.active)
        self.assertNotIn("-latest", self.active)
        self.assertIn(
            "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
            self.active,
        )
        self.assertIn("permissions:", self.active)
        self.assertIn("contents: read", self.active)
        for forbidden in (
            "contents: write", "secrets.", "sudo", "sysadminctl",
            "actions/cache", "Swatinem/rust-cache",
            "if: always()", "continue-on-error", "candidate", "refs/pull/",
            "publish", "deploy", "git push", "gh release",
        ):
            self.assertNotIn(forbidden, self.active)

    def test_workflow_runs_the_slice_with_stdout_and_exit_status_unchanged(self):
        step = self.active.split("name: Verify pinned toolchain and offline example", 1)[1]
        commands = step.split("run: |", 1)[1]
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            runner_temp = root / "runner-temp"
            runner_temp.mkdir()
            runner_temp.chmod(0o755)
            stub = root / "scripts/tests/d1_toolchain_preflight.py"
            stub.parent.mkdir(parents=True)
            stub.write_text('print("synthetic report")\nraise SystemExit(19)\n')
            result = subprocess.run(
                ["/bin/bash", "-c", commands], cwd=root,
                env={"RUNNER_TEMP": str(runner_temp)}, capture_output=True, text=True,
                timeout=5,
            )
            self.assertEqual(result.returncode, 19, result.stderr)
            self.assertEqual(result.stdout, "synthetic report\n")
            self.assertEqual(list(runner_temp.iterdir()), [])

class ScriptBoundaryTests(unittest.TestCase):
    def test_script_has_no_privilege_account_or_candidate_path(self):
        text = (HERE / "d1_toolchain_preflight.py").read_text(encoding="utf-8")
        for forbidden in (
            "sysadminctl", "HOSTED_EXECUTION_PROVED", "refs/pull/",
            "rustup-init", "RUSTUP_HOME", "--generate-lockfile",
            "git push", "gh release", "--report", "--_result",
            "Path(result)",
        ):
            self.assertNotIn(forbidden, text)
        for required in (
            "(deny network*)", "(deny file-write*)", "--offline",
            "--locked", "RUST_ARCHIVE_SHA256", "RUST_CHANNEL_SHA256",
            "sandbox-exec", "toolchain-preflight-example-ok",
            "prepare_temp_layout", "verify_installed_tree",
            "permission_denial_errno", "errno.EPERM", "errno.EACCES",
            "positive_after",
        ):
            self.assertIn(required, text)
        self.assertLess(
            text.index("verify_installed_tree("),
            text.index("rustc_result = run_checked"),
        )
        self.assertLess(
            text.index("verify_installed_tree("),
            text.index("cargo_result = run_checked"),
        )


if __name__ == "__main__":
    unittest.main()
