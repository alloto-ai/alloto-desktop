from __future__ import annotations

import http.client
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest import mock as unittest_mock
from pathlib import Path

VERIFY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = VERIFY_DIR.parents[1]
sys.path.insert(0, str(VERIFY_DIR))
import wsl2_acceptance as wsl  # noqa: E402

KEY = wsl.loopback.TEST_API_KEY
PORT = 45873


def _managed_claude() -> bytes:
    document = {
        "env": {
            "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{PORT}",
            "ANTHROPIC_AUTH_TOKEN": KEY,
            "ALLOTO_MANAGED": "1",
            "ANTHROPIC_MODEL": wsl.SUPPORTED_MODEL,
        },
        "editor": {"fontSize": 14},
    }
    return (json.dumps(document, indent=2) + "\n").encode("utf-8")


def _managed_codex() -> bytes:
    return (
        'approval_policy = "never"\n'
        'model = "'
        + wsl.SUPPORTED_MODEL
        + '"\n'
        'model_provider = "alloto"\n'
        "\n[model_providers.alloto]\n"
        'name = "Alloto"\n'
        f'base_url = "http://127.0.0.1:{PORT}/v1"\n'
        'wire_api = "responses"\n'
        f'experimental_bearer_token = "{KEY}"\n'
    ).encode("utf-8")


def _originals(client_id: str) -> dict[str, bytes]:
    return wsl.fixture_files_in_config_dir(client_id)


def _status_report(rows: list[dict]) -> dict:
    return {"schema_version": 1, "command": "status", "results": rows}


ELF_X86_64_HEADER = (
    b"\x7fELF"
    + bytes([2, 1, 1, 0])
    + b"\x00" * 8
    + (2).to_bytes(2, "little")
    + (62).to_bytes(2, "little")
    + b"\x00" * 4
)


def _top_manifest(client_id: str) -> dict:
    layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
    return {
        "name": layout.top_package,
        "version": layout.top_version,
        "optionalDependencies": {layout.platform_dependency: layout.platform_specifier},
    }


def _platform_manifest(client_id: str) -> dict:
    layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
    return {
        "name": layout.platform_manifest_name,
        "version": layout.platform_manifest_version,
        "os": ["linux"],
        "cpu": ["x64"],
    }


def _write_json(path: Path, document: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document), encoding="utf-8")


def _build_install_layout(
    root: Path,
    client_id: str,
    kind: str,
    *,
    top: dict | None = None,
    platform: dict | None = None,
    binary: bytes | None = ELF_X86_64_HEADER,
) -> Path:
    layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
    node_modules = root / "lib" / "node_modules"
    _write_json(
        Path(layout.top_manifest_path(str(node_modules))),
        _top_manifest(client_id) if top is None else top,
    )
    directories = layout.platform_package_dirs(str(node_modules))
    directory = Path(directories[0 if kind == "hoisted" else 1])
    _write_json(
        directory / "package.json",
        _platform_manifest(client_id) if platform is None else platform,
    )
    if binary is not None:
        destination = directory / layout.binary_relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(binary)
        destination.chmod(0o755)
    return node_modules


def _local_manifest_reader():
    def read(path: str) -> dict | None:
        file = Path(path)
        if not file.exists():
            return None
        return wsl.parse_client_manifest(file.read_bytes())

    return read


class NamingAndPathTests(unittest.TestCase):
    def test_distro_name_is_unique_and_fixture_prefixed(self) -> None:
        for suffix in ("Ab12cd", "000000", "Zz9Zz9"):
            name = wsl.make_distro_name(suffix)
            self.assertEqual(name, "alloto-wsl2-" + suffix)
            self.assertEqual(wsl.validate_distro_name(name), name)
        for bad in ("../x", "a/b", "short", "", "Ab12c-"):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.make_distro_name(bad)

    def test_validate_distro_name_only_accepts_fixture_prefix(self) -> None:
        for bad in ("Ubuntu-24.04", "alloto-wsl2-", "alloto-wsl2-a/b", "alloto-wsl2-" + "a" * 60):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.validate_distro_name(bad)

    def test_to_wsl_path_maps_every_drive_letter_and_rejects_traversal(self) -> None:
        self.assertEqual(
            wsl.to_wsl_path(r"C:\Users\runneradmin\AppData\Local\Temp\x"),
            "/mnt/c/Users/runneradmin/AppData/Local/Temp/x",
        )
        self.assertEqual(
            wsl.to_wsl_path("D:\\a\\_temp\\alloto-installed-smoke-Ab12cd\\proof"),
            "/mnt/d/a/_temp/alloto-installed-smoke-Ab12cd/proof",
        )
        self.assertEqual(wsl.to_wsl_path(r"E:\file"), "/mnt/e/file")
        for bad in ("/home/alloto", r"\\server\share\x", r"C:\a\..\b", "relative\\path"):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.to_wsl_path(bad)


class WslOutputAndRegistryTests(unittest.TestCase):
    def test_running_list_filters_localized_noise_and_handles_utf16(self) -> None:
        raw = "There are no running distributions.\r\n".encode("utf-16-le")
        self.assertEqual(
            wsl.parse_running_distributions(["alloto-wsl2-Ab12cd"], raw, 0), []
        )
        names = "alloto-wsl2-Ab12cd\r\nOther\r\n".encode("utf-8")
        self.assertEqual(
            wsl.parse_running_distributions(["alloto-wsl2-Ab12cd"], names, 0),
            ["alloto-wsl2-Ab12cd"],
        )
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.parse_running_distributions([], b"", 1)

    def test_registry_summary_requires_exactly_one_version_two(self) -> None:
        wsl.registry_summary([{"name": "alloto-wsl2-Ab12cd", "version": 2}], "alloto-wsl2-Ab12cd")
        for entries in (
            [],
            [{"name": "Ubuntu", "version": 2}],
            [{"name": "alloto-wsl2-Ab12cd", "version": 1}],
            [
                {"name": "alloto-wsl2-Ab12cd", "version": 2},
                {"name": "Ubuntu", "version": 2},
            ],
        ):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.registry_summary(entries, "alloto-wsl2-Ab12cd")

    def test_process_trace_rejects_any_wsl_process_start(self) -> None:
        wsl.assert_no_wsl_process_events([])
        wsl.assert_no_wsl_process_events([{"process_name": "notepad.exe", "process_id": 4}])
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.assert_no_wsl_process_events([{"process_name": "wsl.exe", "process_id": 7}])
        events = wsl.parse_process_trace(
            '{"process_name":"WSL.EXE","process_id":1}\n\n{"process_name":"other"}'
        )
        self.assertEqual(len(events), 2)
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.assert_no_wsl_process_events(events)
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.parse_process_trace("not-json\n")


class CommandAndEnvironmentTests(unittest.TestCase):
    def test_configure_and_undo_use_existing_wsl_flags_and_never_arguments_for_key(self) -> None:
        for client_id in ("claude-code", "codex"):
            configure = wsl.configure_argv(client_id, "alloto-wsl2-Ab12cd")
            self.assertEqual(
                configure,
                [
                    "configure",
                    "--client",
                    client_id,
                    "--wsl",
                    "alloto-wsl2-Ab12cd",
                    "--key-stdin",
                ],
            )
            self.assertNotIn(KEY, configure)
            undo = wsl.undo_argv(client_id, "alloto-wsl2-Ab12cd")
            self.assertEqual(
                undo,
                ["undo", "--client", client_id, "--wsl", "alloto-wsl2-Ab12cd"],
            )
        self.assertEqual(wsl.status_argv(), ["status"])
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.configure_argv("strix", "alloto-wsl2-Ab12cd")

    def test_gateway_argv_contains_paths_only_and_config_has_the_synthetic_key(self) -> None:
        with tempfile.TemporaryDirectory():
            config = wsl.gateway_config(
                45873,
                KEY,
                r"D:\proof\state.json",
                r"D:\proof\evidence.jsonl",
            )
            self.assertEqual(config["apiKey"], KEY)
            self.assertEqual(config["port"], 45873)
            self.assertEqual(config["stateFile"], "/mnt/d/proof/state.json")
            self.assertEqual(config["evidenceFile"], "/mnt/d/proof/evidence.jsonl")
            argv = wsl.gateway_argv(
                "wsl.exe",
                "alloto-wsl2-Ab12cd",
                r"D:\repo\scripts\wsl2-verification\wsl_gateway.mjs",
                r"D:\proof\wsl-gateway.json",
            )
            self.assertTrue(all(KEY not in item for item in argv))
            self.assertEqual(
                argv[-2:],
                [
                    "/mnt/d/repo/scripts/wsl2-verification/wsl_gateway.mjs",
                    "/mnt/d/proof/wsl-gateway.json",
                ],
            )
            self.assertIn("-u", argv)
            self.assertEqual(argv[argv.index("-u") + 1], "alloto")

    def test_client_environment_has_no_ambient_credentials_or_config_overrides(self) -> None:
        pairs = wsl.client_environment_pairs(home=wsl.FIXTURE_HOME, temp_dir="/tmp")
        keys = {item.split("=", 1)[0] for item in pairs}
        for forbidden in (
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_AUTH_TOKEN",
            "CLAUDE_CODE_OAUTH_TOKEN",
            "OPENAI_API_KEY",
            "ALLOTO_API_KEY",
            "CLAUDE_CONFIG_DIR",
            "CODEX_HOME",
        ):
            self.assertNotIn(forbidden, keys)
        self.assertIn(f"HOME={wsl.FIXTURE_HOME}", pairs)
        self.assertTrue(any(item.startswith("PATH=") and ".npm-global/bin" in item for item in pairs))
        self.assertTrue(any(item == "DISABLE_TELEMETRY=1" for item in pairs))

    def test_pinned_artifact_constants_are_exact_and_official(self) -> None:
        self.assertTrue(wsl.UBUNTU_URL.startswith("https://cloud-images.ubuntu.com/wsl/"))
        self.assertTrue(wsl.NODE_URL.startswith("https://nodejs.org/dist/"))
        self.assertEqual(len(wsl.UBUNTU_SHA256), 64)
        self.assertEqual(len(wsl.NODE_SHA256), 64)
        self.assertEqual(wsl.CLAUDE_CODE_VERSION, "2.1.358")
        self.assertEqual(wsl.CODEX_VERSION, "0.180.0")
        self.assertTrue(wsl.CLAUDE_NATIVE_BINARY.startswith(wsl.CLIENTS_PREFIX))
        self.assertTrue(wsl.CODEX_NATIVE_BINARY.endswith("/codex"))


class PinnedClientLayoutTests(unittest.TestCase):
    def test_layout_relationships_cover_exact_official_platform_packages(self) -> None:
        self.assertEqual(set(wsl.PINNED_CLIENT_LAYOUTS), set(wsl.CLIENT_IDS))
        claude = wsl.PINNED_CLIENT_LAYOUTS["claude-code"]
        self.assertEqual(claude.top_package, "@anthropic-ai/claude-code")
        self.assertEqual(claude.top_version, "2.1.358")
        self.assertEqual(claude.platform_dependency, "@anthropic-ai/claude-code-linux-x64")
        self.assertEqual(claude.platform_specifier, "2.1.358")
        self.assertEqual(claude.platform_manifest_name, "@anthropic-ai/claude-code-linux-x64")
        self.assertEqual(claude.platform_manifest_version, "2.1.358")
        self.assertEqual(claude.binary_relative, "claude")
        codex = wsl.PINNED_CLIENT_LAYOUTS["codex"]
        self.assertEqual(codex.top_package, "@openai/codex")
        self.assertEqual(codex.top_version, "0.180.0")
        self.assertEqual(codex.platform_dependency, "@openai/codex-linux-x64")
        self.assertEqual(codex.platform_specifier, "npm:@openai/codex@0.180.0-linux-x64")
        self.assertEqual(codex.platform_manifest_name, "@openai/codex")
        self.assertEqual(codex.platform_manifest_version, "0.180.0-linux-x64")
        self.assertEqual(
            codex.binary_relative, "vendor/x86_64-unknown-linux-musl/bin/codex"
        )
        self.assertEqual(
            wsl.CLAUDE_NATIVE_BINARY,
            f"{wsl.GLOBAL_NODE_MODULES}/{claude.platform_dependency}/claude",
        )
        self.assertEqual(
            wsl.CODEX_NATIVE_BINARY,
            f"{wsl.GLOBAL_NODE_MODULES}/{codex.platform_dependency}/"
            "vendor/x86_64-unknown-linux-musl/bin/codex",
        )
        for layout in wsl.PINNED_CLIENT_LAYOUTS.values():
            top_dir = f"{wsl.GLOBAL_NODE_MODULES}/{layout.top_package}"
            hoisted, nested = layout.platform_package_dirs()
            self.assertEqual(layout.top_manifest_path(), f"{top_dir}/package.json")
            self.assertEqual(hoisted, f"{wsl.GLOBAL_NODE_MODULES}/{layout.platform_dependency}")
            self.assertEqual(
                nested,
                f"{top_dir}/node_modules/{layout.platform_dependency}",
            )
            self.assertEqual(
                layout.candidate_binary_paths(),
                (
                    f"{hoisted}/{layout.binary_relative}",
                    f"{nested}/{layout.binary_relative}",
                ),
            )

    def test_resolves_hoisted_and_nested_real_install_layouts_for_both_clients(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            for index, kind in enumerate(("hoisted", "nested")):
                with self.subTest(client=client_id, layout=kind), tempfile.TemporaryDirectory() as temp:
                    node_modules = _build_install_layout(Path(temp), client_id, kind)
                    resolved = wsl.resolve_pinned_client_binary(
                        layout,
                        _local_manifest_reader(),
                        node_modules_root=str(node_modules),
                    )
                    package_dir = Path(layout.platform_package_dirs(str(node_modules))[index])
                    expected = package_dir / layout.binary_relative
                    self.assertEqual(Path(resolved), expected)
                    self.assertTrue(expected.is_file())
                    wsl.validate_linux_x64_elf_header(expected.read_bytes()[:20])

    def test_node_module_resolution_matches_both_codex_layouts(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        layout = wsl.PINNED_CLIENT_LAYOUTS["codex"]
        for index, kind in enumerate(("hoisted", "nested")):
            with self.subTest(layout=kind), tempfile.TemporaryDirectory() as temp:
                node_modules = _build_install_layout(Path(temp), "codex", kind)
                top_dir = Path(layout.top_manifest_path(str(node_modules))).parent
                probe = top_dir / "bin" / "resolve-platform.cjs"
                probe.parent.mkdir(parents=True, exist_ok=True)
                probe.write_text(
                    "const path = require('node:path');\n"
                    "const resolved = require.resolve('@openai/codex-linux-x64/package.json');\n"
                    "process.stdout.write(path.dirname(resolved));\n",
                    encoding="utf-8",
                )
                completed = subprocess.run(
                    [node, str(probe)],
                    cwd=top_dir,
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    check=False,
                    timeout=30,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                expected_dir = Path(layout.platform_package_dirs(str(node_modules))[index])
                self.assertEqual(
                    Path(completed.stdout.decode("utf-8")).resolve(),
                    expected_dir.resolve(),
                )
                resolved = wsl.resolve_pinned_client_binary(
                    layout,
                    _local_manifest_reader(),
                    node_modules_root=str(node_modules),
                )
                self.assertEqual(Path(resolved), expected_dir / layout.binary_relative)

    def test_top_package_manifest_mismatch_fails_closed(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            base = _top_manifest(client_id)
            wrong_optional = json.loads(json.dumps(base))
            wrong_optional["optionalDependencies"][layout.platform_dependency] = "0.0.0"
            missing_optional = json.loads(json.dumps(base))
            missing_optional["optionalDependencies"] = {}
            cases = {
                "wrong-name": dict(base, name="@example/not-the-pinned-client"),
                "wrong-version": dict(base, version="0.0.0"),
                "wrong-platform-pin": wrong_optional,
                "missing-platform-pin": missing_optional,
                "no-optional-dependencies": {
                    "name": layout.top_package,
                    "version": layout.top_version,
                },
            }
            for name, manifest in cases.items():
                with self.subTest(client=client_id, case=name), tempfile.TemporaryDirectory() as temp:
                    node_modules = _build_install_layout(
                        Path(temp), client_id, "hoisted", top=manifest
                    )
                    with self.assertRaises(wsl.WslAcceptanceError) as caught:
                        wsl.resolve_pinned_client_binary(
                            layout,
                            _local_manifest_reader(),
                            node_modules_root=str(node_modules),
                        )
                    self.assertEqual(
                        str(caught.exception), "pinned_clients_top_package_mismatch"
                    )
            with self.subTest(client=client_id, case="missing-top-manifest"), tempfile.TemporaryDirectory() as temp:
                node_modules = _build_install_layout(Path(temp), client_id, "hoisted")
                Path(layout.top_manifest_path(str(node_modules))).unlink()
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.resolve_pinned_client_binary(
                        layout,
                        _local_manifest_reader(),
                        node_modules_root=str(node_modules),
                    )
                self.assertEqual(
                    str(caught.exception), "pinned_clients_top_package_mismatch"
                )

    def test_platform_package_manifest_mismatch_fails_closed(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            base = _platform_manifest(client_id)
            cases = {
                "wrong-name": dict(base, name="@example/not-the-pinned-native-package"),
                "wrong-version": dict(base, version="0.0.0"),
                "wrong-os": dict(base, os=["darwin"]),
                "wrong-cpu": dict(base, cpu=["arm64"]),
                "missing-os": {key: value for key, value in base.items() if key != "os"},
                "missing-cpu": {key: value for key, value in base.items() if key != "cpu"},
            }
            if layout.platform_dependency != layout.platform_manifest_name:
                cases["alias-name-instead-of-manifest-name"] = dict(
                    base, name=layout.platform_dependency
                )
            for name, manifest in cases.items():
                with self.subTest(client=client_id, case=name), tempfile.TemporaryDirectory() as temp:
                    node_modules = _build_install_layout(
                        Path(temp), client_id, "nested", platform=manifest
                    )
                    with self.assertRaises(wsl.WslAcceptanceError) as caught:
                        wsl.resolve_pinned_client_binary(
                            layout,
                            _local_manifest_reader(),
                            node_modules_root=str(node_modules),
                        )
                    self.assertEqual(
                        str(caught.exception), "pinned_clients_platform_package_mismatch"
                    )

    def test_missing_platform_package_fails_closed(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            with self.subTest(client=client_id), tempfile.TemporaryDirectory() as temp:
                node_modules = Path(temp) / "lib" / "node_modules"
                _write_json(
                    Path(layout.top_manifest_path(str(node_modules))),
                    _top_manifest(client_id),
                )
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.resolve_pinned_client_binary(
                        layout,
                        _local_manifest_reader(),
                        node_modules_root=str(node_modules),
                    )
                self.assertEqual(
                    str(caught.exception), "pinned_clients_native_binary_missing"
                )

    def test_two_platform_copies_are_ambiguous_and_never_chosen(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            with self.subTest(client=client_id), tempfile.TemporaryDirectory() as temp:
                node_modules = _build_install_layout(Path(temp), client_id, "hoisted")
                hoisted, nested = layout.platform_package_dirs(str(node_modules))
                _write_json(Path(nested) / "package.json", _platform_manifest(client_id))
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.resolve_pinned_client_binary(
                        layout,
                        _local_manifest_reader(),
                        node_modules_root=str(node_modules),
                    )
                self.assertEqual(
                    str(caught.exception), "pinned_clients_platform_package_ambiguous"
                )

    def test_wrong_version_at_either_candidate_is_never_bypassed(self) -> None:
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            for valid_kind, invalid_kind in (("nested", "hoisted"), ("hoisted", "nested")):
                with self.subTest(client=client_id, valid=valid_kind), tempfile.TemporaryDirectory() as temp:
                    node_modules = _build_install_layout(Path(temp), client_id, valid_kind)
                    hoisted, nested = layout.platform_package_dirs(str(node_modules))
                    target = Path(hoisted if invalid_kind == "hoisted" else nested)
                    _write_json(
                        target / "package.json",
                        dict(_platform_manifest(client_id), version="9.9.9"),
                    )
                    with self.assertRaises(wsl.WslAcceptanceError) as caught:
                        wsl.resolve_pinned_client_binary(
                            layout,
                            _local_manifest_reader(),
                            node_modules_root=str(node_modules),
                        )
                    self.assertEqual(
                        str(caught.exception), "pinned_clients_platform_package_mismatch"
                    )

    def test_unreadable_or_non_object_manifest_fails_closed(self) -> None:
        for raw in (b"not-json", b"[]", b'"text"', b"\xff\xfe"):
            with self.subTest(raw=raw):
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.parse_client_manifest(raw)
                self.assertEqual(
                    str(caught.exception), "pinned_clients_manifest_unreadable"
                )
        for client_id in wsl.CLIENT_IDS:
            layout = wsl.PINNED_CLIENT_LAYOUTS[client_id]
            for target in ("top", "platform"):
                with self.subTest(client=client_id, target=target), tempfile.TemporaryDirectory() as temp:
                    node_modules = _build_install_layout(Path(temp), client_id, "hoisted")
                    path = (
                        Path(layout.top_manifest_path(str(node_modules)))
                        if target == "top"
                        else Path(layout.platform_package_dirs(str(node_modules))[0]) / "package.json"
                    )
                    path.write_text("{broken", encoding="utf-8")
                    with self.assertRaises(wsl.WslAcceptanceError) as caught:
                        wsl.resolve_pinned_client_binary(
                            layout,
                            _local_manifest_reader(),
                            node_modules_root=str(node_modules),
                        )
                    self.assertEqual(
                        str(caught.exception), "pinned_clients_manifest_unreadable"
                    )

    def test_elf_header_requires_linux_x86_64_executable_or_dyn(self) -> None:
        exec_header = ELF_X86_64_HEADER
        dyn_header = exec_header[:16] + (3).to_bytes(2, "little") + exec_header[18:]
        for header in (exec_header, dyn_header):
            wsl.validate_linux_x64_elf_header(header)
        bad_headers = {
            "mach-o": b"\xcf\xfa\xed\xfe" + b"\x00" * 16,
            "short": b"\x7fELF\x02\x01\x01",
            "elf32": b"\x7fELF" + bytes([1, 1, 1, 0]) + b"\x00" * 8 + b"\x02\x00\x3e\x00",
            "big-endian": b"\x7fELF" + bytes([2, 2, 1, 0]) + b"\x00" * 8 + b"\x00\x3e\x00\x02",
            "relocatable": exec_header[:16] + (1).to_bytes(2, "little") + exec_header[18:],
            "aarch64": exec_header[:18] + (183).to_bytes(2, "little"),
            "i386": exec_header[:18] + (3).to_bytes(2, "little"),
            "arm": exec_header[:18] + (40).to_bytes(2, "little"),
        }
        for name, header in bad_headers.items():
            with self.subTest(case=name):
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.validate_linux_x64_elf_header(header)
                self.assertEqual(
                    str(caught.exception), "pinned_clients_native_binary_not_elf_x64"
                )
        self.assertEqual(wsl.parse_elf_header_hex(" 7F454C46\n"), b"\x7fELF")
        for bad in ("", "7f45 4c", "zz", "abc"):
            with self.subTest(hex=bad):
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    wsl.parse_elf_header_hex(bad)
                self.assertEqual(
                    str(caught.exception), "pinned_clients_native_binary_not_elf_x64"
                )

    def test_live_resolution_accepts_nested_candidate_and_run_client_uses_it(self) -> None:
        lane = wsl.WslAcceptance.__new__(wsl.WslAcceptance)
        lane.distro = wsl.make_distro_name("Ab12cd")
        manifests: dict[str, dict | None] = {}
        for client_id, layout in wsl.PINNED_CLIENT_LAYOUTS.items():
            manifests[layout.top_manifest_path()] = _top_manifest(client_id)
            hoisted, nested = layout.platform_package_dirs()
            manifests[f"{hoisted}/package.json"] = None
            manifests[f"{nested}/package.json"] = _platform_manifest(client_id)
        lane._wsl_optional_manifest = lambda path: manifests.get(path)  # type: ignore[method-assign]
        resolved = lane.resolve_pinned_clients()
        for client_id, layout in wsl.PINNED_CLIENT_LAYOUTS.items():
            nested = layout.platform_package_dirs()[1]
            self.assertEqual(resolved[client_id], f"{nested}/{layout.binary_relative}")
        lane.resolved_client_binaries = resolved
        lane.key = KEY
        lane.prompts = {"first": "fixed local prompt"}
        lane._wsl_env = {}
        completed = subprocess.CompletedProcess([], 0, b"ok", b"")
        with (
            unittest_mock.patch.object(wsl, "wsl_executable", return_value="wsl.exe"),
            unittest_mock.patch.object(wsl.subprocess, "run", return_value=completed) as run,
        ):
            lane.run_client("claude-code")
        command = run.call_args.args[0]
        self.assertIn(
            f"{wsl.PINNED_CLIENT_LAYOUTS['claude-code'].platform_package_dirs()[1]}/claude",
            command,
        )
        self.assertNotIn(wsl.CLAUDE_NATIVE_BINARY, command)
        lane.resolved_client_binaries = {}
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane._native_binary("claude-code")
        self.assertEqual(
            str(caught.exception), "pinned_clients_native_binary_unresolved"
        )


    def test_live_manifest_reader_returns_none_only_for_absent(self) -> None:
        lane = wsl.WslAcceptance.__new__(wsl.WslAcceptance)
        lane.distro = wsl.make_distro_name("Ab12cd")

        def respond(returncode: int, stdout: bytes = b""):
            def fake_wsl(args, *, timeout: int = 0):
                return subprocess.CompletedProcess(list(args), returncode, stdout, b"")

            return fake_wsl

        lane._wsl = respond(44)  # type: ignore[method-assign]
        self.assertIsNone(lane._wsl_optional_manifest("/x/package.json"))
        lane._wsl = respond(45)  # type: ignore[method-assign]
        with unittest_mock.patch.object(wsl, "emit_safe_failure"):
            with self.assertRaises(wsl.WslAcceptanceError) as caught:
                lane._wsl_optional_manifest("/x/package.json")
        self.assertEqual(str(caught.exception), "pinned_clients_manifest_unreadable")
        lane._wsl = respond(0, b'{"name":"@openai/codex"}')  # type: ignore[method-assign]
        self.assertEqual(
            lane._wsl_optional_manifest("/x/package.json"),
            {"name": "@openai/codex"},
        )
        lane._wsl = respond(0, b"{broken")  # type: ignore[method-assign]
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane._wsl_optional_manifest("/x/package.json")
        self.assertEqual(str(caught.exception), "pinned_clients_manifest_unreadable")

    def test_live_binary_verification_requires_two_x86_64_elf_headers(self) -> None:
        lane = wsl.WslAcceptance.__new__(wsl.WslAcceptance)
        resolved = {
            client_id: wsl.PINNED_CLIENT_LAYOUTS[client_id].candidate_binary_paths()[1]
            for client_id in wsl.CLIENT_IDS
        }
        good = (ELF_X86_64_HEADER.hex() + "\n") * 2
        seen: list[tuple[str, ...]] = []

        def respond(stdout: str):
            def fake_script(script: str, args=(), *, timeout: int = 0, code: str = ""):
                seen.append(tuple(args))
                return subprocess.CompletedProcess([], 0, stdout.encode("ascii"), b"")

            return fake_script

        lane._wsl_user_script = respond(good)  # type: ignore[method-assign]
        lane.verify_pinned_native_binaries(resolved)
        self.assertEqual(
            seen[-1][:2],
            (resolved["claude-code"], resolved["codex"]),
        )
        wrong_arch = (
            ELF_X86_64_HEADER.hex()
            + "\n"
            + (ELF_X86_64_HEADER[:18] + (183).to_bytes(2, "little")).hex()
            + "\n"
        )
        lane._wsl_user_script = respond(wrong_arch)  # type: ignore[method-assign]
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane.verify_pinned_native_binaries(resolved)
        self.assertEqual(
            str(caught.exception), "pinned_clients_native_binary_not_elf_x64"
        )
        lane._wsl_user_script = respond(ELF_X86_64_HEADER.hex() + "\n")  # type: ignore[method-assign]
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane.verify_pinned_native_binaries(resolved)
        self.assertEqual(str(caught.exception), "pinned_clients_native_binary_missing")
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane.verify_pinned_native_binaries(
                {
                    "claude-code": "/somewhere/else/claude",
                    "codex": resolved["codex"],
                }
            )
        self.assertEqual(
            str(caught.exception), "pinned_clients_native_binary_unresolved"
        )

    # The script runs inside the Linux distribution, never on the Windows host.
    @unittest.skipUnless(Path("/bin/sh").is_file(), "requires a POSIX shell")
    def test_probe_script_reads_hex_headers_and_prepares_fixture_dirs(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            claude = root / "claude"
            codex = root / "codex"
            for binary in (claude, codex):
                binary.write_bytes(ELF_X86_64_HEADER + b"\x00" * 64)
                binary.chmod(0o755)
            work = root / "work"
            local_bin = root / "local-bin"
            empty_mcp = root / "empty-mcp.json"
            completed = subprocess.run(
                [
                    "/bin/sh",
                    "-c",
                    wsl._PINNED_NATIVE_PROBE_SCRIPT,
                    "sh",
                    str(claude),
                    str(codex),
                    str(work),
                    str(local_bin),
                    str(empty_mcp),
                ],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=30,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            lines = completed.stdout.decode("ascii").splitlines()
            self.assertEqual(len(lines), 2)
            for line in lines:
                wsl.validate_linux_x64_elf_header(wsl.parse_elf_header_hex(line))
            self.assertTrue(work.is_dir())
            self.assertTrue(local_bin.is_dir())
            self.assertEqual(empty_mcp.read_bytes(), b"")
            self.assertEqual(empty_mcp.stat().st_mode & 0o777, 0o600)


class ReportAndConfigTests(unittest.TestCase):
    def test_cli_report_must_target_exactly_the_wsl_scope(self) -> None:
        good = {
            "schema_version": 1,
            "command": "configure",
            "results": [
                {
                    "client_id": "codex",
                    "scope": "wsl:alloto-wsl2-Ab12cd",
                    "state": "configured",
                    "can_undo": True,
                }
            ],
        }
        wsl.validate_cli_report(good, "configure", "codex", "alloto-wsl2-Ab12cd", "configured")
        bad_scope = json.loads(json.dumps(good))
        bad_scope["results"][0]["scope"] = "native"
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.validate_cli_report(
                bad_scope, "configure", "codex", "alloto-wsl2-Ab12cd", "configured"
            )
        bad_state = json.loads(json.dumps(good))
        bad_state["results"][0]["state"] = "conflict"
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.validate_cli_report(
                bad_state, "configure", "codex", "alloto-wsl2-Ab12cd", "configured"
            )

    def test_managed_claude_and_codex_configs_require_loopback_and_synthetic_key(self) -> None:
        wsl.verify_managed_bytes("claude-code", _managed_claude(), KEY, PORT)
        wsl.verify_managed_bytes("codex", _managed_codex(), KEY, PORT)
        for client_id, data in (
            ("claude-code", _managed_claude()),
            ("codex", _managed_codex()),
        ):
            production = data.replace(b"127.0.0.1:", b"api.alloto.ai:")
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.verify_managed_bytes(client_id, production, KEY, PORT)
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.verify_managed_bytes(client_id, data.replace(KEY.encode(), b"other"), KEY, PORT)

    def test_codex_config_rejects_missing_unrelated_setting(self) -> None:
        data = _managed_codex().replace(b'approval_policy = "never"\n', b"")
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_managed_bytes("codex", data, KEY, PORT)

    def test_byte_equality_check_reports_the_first_changed_file(self) -> None:
        originals = {".claude/settings.json": b"original\x00bytes"}
        wsl.verify_byte_equality(originals, lambda _: b"original\x00bytes")
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            wsl.verify_byte_equality(originals, lambda _: b"changed")
        self.assertIn("restore_bytes", str(caught.exception))

    def test_symlink_probe_requires_exact_link_and_target(self) -> None:
        probe = b"link\n/mnt/d/target/claude-real\n"
        wsl.verify_symlink_preserved(probe, "/mnt/d/target/claude-real", "case")
        for bad in (
            b"other\n",
            b"missing\n",
            b"link\n/mnt/d/other\n",
            b"link\n",
        ):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.verify_symlink_preserved(bad, "/mnt/d/target/claude-real", "case")


class RestoreAndDiscoveryHelperTests(unittest.TestCase):
    def test_cold_discovery_rows_require_both_installed_clients_in_wsl_scope(self) -> None:
        distro = wsl.make_distro_name("Ab12cd")
        rows = [
            {"client_id": "claude-code", "scope": f"wsl:{distro}", "installed": True},
            {"client_id": "codex", "scope": f"wsl:{distro}", "installed": True},
        ]
        wsl.verify_cold_discovery_rows(_status_report(rows), distro)
        missing = _status_report(rows[:1])
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            wsl.verify_cold_discovery_rows(missing, distro)
        self.assertEqual(str(caught.exception), "cold_discovery_missing_codex")
        wrong_scope = _status_report(
            [
                dict(rows[0], scope="native"),
                dict(rows[1], scope="wsl:alloto-wsl2-Zz9Zz9"),
            ]
        )
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_cold_discovery_rows(wrong_scope, distro)
        not_installed = _status_report(
            [dict(rows[0], installed=False), rows[1]]
        )
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_cold_discovery_rows(not_installed, distro)
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_cold_discovery_rows({"schema_version": 1, "command": "status", "results": rows, "error": {"code": "unavailable"}}, distro)

    def test_codex_menu_must_be_the_named_list_with_the_selected_model(self) -> None:
        path = f"{wsl.FIXTURE_HOME}/.codex/{wsl.CODEX_MENU}"
        config = f'model = "one"\nmodel_catalog_json = "{path}"\n'.encode()
        menu = b'{"models":[{"slug":"one"}]}'
        wsl.verify_codex_menu(config, menu, path)
        for bad_config, bad_menu, code in (
            (b'model = "one"\n', menu, "codex_menu_path"),
            (config, b'{"models":[]}', "codex_menu_models"),
            (config, b'{"models":[{"slug":"two"}]}', "codex_menu_models"),
            (config, b"{", "codex_menu_unreadable"),
            (config, b"[]", "codex_menu_unreadable"),
        ):
            with self.assertRaises(wsl.WslAcceptanceError) as caught:
                wsl.verify_codex_menu(bad_config, bad_menu, path)
            self.assertEqual(str(caught.exception), code)
        self.assertEqual(
            wsl.managed_names("codex", ["config.toml"]), {"config.toml", wsl.CODEX_MENU}
        )
        self.assertEqual(wsl.managed_names("claude-code", ["a"]), {"a"})

    def test_restored_config_requires_exact_bytes_file_set_and_mode(self) -> None:
        originals = {"settings.json": b"original", "auth.json": b"\x00auth\xff"}
        wsl.verify_restored_config(
            "codex",
            originals,
            read=lambda relative: originals[relative],
            listing=list(originals),
            mode=lambda relative: "600",
        )
        with self.assertRaises(wsl.WslAcceptanceError) as extra:
            wsl.verify_restored_config(
                "codex",
                originals,
                read=lambda relative: originals[relative],
                listing=[*originals, "settings.json.tmp"],
                mode=lambda relative: "600",
            )
        self.assertIn("restore_extra_files", str(extra.exception))
        with self.assertRaises(wsl.WslAcceptanceError) as mode_error:
            wsl.verify_restored_config(
                "codex",
                originals,
                read=lambda relative: originals[relative],
                listing=list(originals),
                mode=lambda relative: "644",
            )
        self.assertIn("restore_mode", str(mode_error.exception))
        with self.assertRaises(wsl.WslAcceptanceError) as bytes_error:
            wsl.verify_restored_config(
                "codex",
                originals,
                read=lambda relative: b"changed",
                listing=list(originals),
                mode=lambda relative: "600",
            )
        self.assertIn("restore_bytes", str(bytes_error.exception))

    def test_synthetic_key_is_rejected_in_argv_and_environment(self) -> None:
        wsl.assert_no_synthetic_key(["alloto-desktop", "configure"], {"HOME": "/tmp"}, KEY)
        with self.assertRaises(wsl.WslAcceptanceError) as argv_error:
            wsl.assert_no_synthetic_key(["alloto-desktop", KEY], {}, KEY)
        self.assertEqual(str(argv_error.exception), "synthetic_key_in_argv")
        with self.assertRaises(wsl.WslAcceptanceError) as env_error:
            wsl.assert_no_synthetic_key(["alloto-desktop"], {"TOKEN": KEY}, KEY)
        self.assertEqual(str(env_error.exception), "synthetic_key_in_env")
        wsl.assert_no_synthetic_key(["alloto-desktop", KEY], {"TOKEN": KEY}, None)


class WorkflowContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.text = (
            REPO_ROOT / ".github/workflows/wsl2-setup-acceptance.yml"
        ).read_text(encoding="utf-8")
        self.readme = (
            REPO_ROOT / "scripts/wsl2-verification/README.md"
        ).read_text(encoding="utf-8")

    def test_trigger_is_premerge_opt_in_labeled_pr_and_manual_main_dispatch(self) -> None:
        self.assertIn("  pull_request:\n    types: [labeled]\n", self.text)
        self.assertIn("  workflow_dispatch:\n", self.text)
        self.assertNotIn("  pull_request_target:", self.text)
        self.assertIn(wsl.PR_OPT_IN_LABEL, self.text)
        self.assertIn("github.event.label.name == 'wsl2-setup-acceptance'", self.text)
        self.assertIn("github.event.action == 'labeled'", self.text)
        self.assertIn("github.event.sender.type == 'User'", self.text)
        self.assertIn("github.event.pull_request.base.ref == 'main'", self.text)
        self.assertIn("github.event.pull_request.head.repo.full_name == github.repository", self.text)
        self.assertIn("github.event.pull_request.head.repo.fork == false", self.text)
        self.assertIn("github.event.pull_request.head.ref == 'feat/wsl2-client-setup'", self.text)
        self.assertNotIn("github.event.pull_request.head.ref != 'main'", self.text)

    def test_exact_head_branch_is_restricted_in_job_if_and_labeled_event_shell(self) -> None:
        pr_block = self.text.index("elseif ($env:GITHUB_EVENT_NAME -ceq 'pull_request')")
        labeled_check = self.text.index(
            "if ($env:EVENT_ACTION -cne 'labeled')", pr_block
        )
        shell_branch = self.text.index(
            "if ($env:PR_HEAD_REF -cne 'feat/wsl2-client-setup')", pr_block
        )
        dispatch_block = self.text.index("if ($env:GITHUB_EVENT_NAME -ceq 'workflow_dispatch')")
        self.assertLess(dispatch_block, pr_block)
        self.assertLess(pr_block, labeled_check)
        self.assertLess(labeled_check, shell_branch)
        self.assertIn(
            'Fail "pull_request acceptance requires head branch feat/wsl2-client-setup, got: $env:PR_HEAD_REF"',
            self.text,
        )
        self.assertNotIn("IsNullOrWhiteSpace($env:PR_HEAD_REF)", self.text)
        self.assertLess(
            self.text.index("github.event.pull_request.head.ref == 'feat/wsl2-client-setup'"),
            self.text.index("runs-on: windows-2025"),
        )

    def test_docs_do_not_require_main_copy_or_separate_bootstrap_pr(self) -> None:
        readme = " ".join(self.readme.split())
        workflow_comments = " ".join(
            " ".join(
                line.lstrip("#").strip()
                for line in self.text.splitlines()
                if line.lstrip().startswith("#")
            ).split()
        )
        self.assertNotIn(
            "A pull_request workflow can only trigger once this file exists on the default",
            workflow_comments,
        )
        self.assertNotIn("separate same-repository PR", workflow_comments)
        self.assertNotIn("separate same-repository PR", readme)
        self.assertNotIn("Bootstrap prerequisite", readme)
        self.assertNotIn("default branch before `pull_request: labeled` can trigger", readme)
        self.assertIn("refs/pull/<n>/merge", workflow_comments)
        self.assertIn("no separate bootstrap PR", workflow_comments)
        self.assertIn("does NOT need to exist on `main` first", workflow_comments)
        self.assertIn("`workflow_dispatch`. Label events created by `GITHUB_TOKEN`", workflow_comments)
        self.assertIn("user-authenticated `gh` CLI session or the GitHub UI", workflow_comments)
        self.assertIn("refs/pull/<n>/merge", readme)
        self.assertIn("no separate bootstrap PR", readme)
        self.assertIn("does **not** need to exist on `main` first", readme)
        self.assertIn(
            "label events created by `GITHUB_TOKEN` (for example a step in another workflow) cannot trigger new workflow runs",
            readme,
        )
        self.assertIn("user-authenticated `gh` CLI session or the GitHub UI", readme)
        self.assertIn("only manual `workflow_dispatch` requires the workflow on merged `main`", readme)

    def test_guard_runs_before_checkout_and_pins_immutable_head_sha(self) -> None:
        guard = self.text.index("id: guard")
        checkout = self.text.index("uses: actions/checkout@")
        self.assertLess(guard, checkout)
        self.assertIn("refs/pull/", self.text)
        self.assertIn("PR_HEAD_SHA", self.text)
        self.assertIn("steps.guard.outputs.checkout_ref", self.text)
        self.assertIn("persist-credentials: false", self.text)
        self.assertIn("branch --show-current", self.text)
        self.assertIn("pull_request head SHA changed after the guard", self.text)
        self.assertIn("reviewed_sha must equal the main dispatch GITHUB_SHA", self.text)

    def test_runner_permissions_and_no_secret_or_artifact_surface(self) -> None:
        self.assertIn("runs-on: windows-2025", self.text)
        self.assertIn("timeout-minutes: 60", self.text)
        self.assertGreaterEqual(self.text.count("contents: read"), 2)
        self.assertNotIn("${{ secrets.", self.text)
        self.assertNotIn("actions/upload-artifact", self.text)
        self.assertNotIn("secrets: inherit", self.text)
        self.assertIn("profile-hash", self.text)
        self.assertIn("Verify the real hosted profile is unchanged", self.text)


class GatewayEvidenceTests(unittest.TestCase):
    def test_wsl_gateway_rows_require_exact_authenticated_request(self) -> None:
        good = {
            "request_id": 1,
            "method": "POST",
            "path": "/v1/messages",
            "authenticated": True,
            "model": wsl.SUPPORTED_MODEL,
            "status": 200,
            "rejected": None,
        }
        self.assertEqual(wsl.verify_gateway_rows([good], "claude-code"), [1])
        for field, value in (
            ("path", "/v1/responses"),
            ("model", "other"),
            ("status", 400),
            ("authenticated", False),
            ("rejected", "model"),
            ("method", "GET"),
        ):
            changed = dict(good, **{field: value})
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.verify_gateway_rows([changed], "claude-code")
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_gateway_rows([], "claude-code")

    def test_model_list_rows_are_allowed_but_never_replace_the_prompt(self) -> None:
        prompt = {
            "request_id": 2,
            "method": "POST",
            "path": "/v1/messages",
            "authenticated": True,
            "model": wsl.SUPPORTED_MODEL,
            "status": 200,
            "rejected": None,
        }
        models = dict(prompt, request_id=1, method="GET", path="/v1/models")
        self.assertEqual(wsl.verify_gateway_rows([models, prompt], "claude-code"), [1, 2])
        for rows in ([models], [dict(models, authenticated=False), prompt]):
            with self.assertRaises(wsl.WslAcceptanceError):
                wsl.verify_gateway_rows(rows, "claude-code")

    def test_codex_uses_responses_route_and_all_rows_must_be_credited(self) -> None:
        row = {
            "request_id": 7,
            "method": "POST",
            "path": "/v1/responses",
            "authenticated": True,
            "model": wsl.SUPPORTED_MODEL,
            "status": 200,
            "rejected": None,
        }
        self.assertEqual(wsl.verify_gateway_rows([row], "codex"), [7])
        wsl.verify_all_wsl_evidence_credited([row], {7})
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_all_wsl_evidence_credited([row], {8})
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.verify_all_wsl_evidence_credited([row, dict(row, request_id=8)], {7})

    def test_windows_gateway_only_accepts_models_get(self) -> None:
        row = {
            "request_id": 1,
            "method": "GET",
            "path": "/v1/models",
            "authenticated": True,
            "model": wsl.SUPPORTED_MODEL,
            "status": 200,
            "rejected": None,
        }
        wsl.validate_windows_gateway_rows([row])
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.validate_windows_gateway_rows([row], minimum=2)
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.validate_windows_gateway_rows([])
        with self.assertRaises(wsl.WslAcceptanceError):
            wsl.validate_windows_gateway_rows([dict(row, path="/v1/messages", method="POST")])


class CaseLogicTests(unittest.TestCase):
    class FakeLane(wsl.WslAcceptance):
        def __init__(
            self,
            *,
            start_on_status: bool = False,
            cold_rows: list[dict] | None = None,
            status_rows: list[dict] | None = None,
        ) -> None:
            self.distro = wsl.make_distro_name("Ab12cd")
            self.running = True
            self.start_on_status = start_on_status
            self.terminated = False
            self._calls: list[str] = []
            self.port = None
            self.cold_rows = cold_rows
            self.status_rows = status_rows if status_rows is not None else []

        def _distro(self) -> str:
            return wsl.validate_distro_name(self.distro)

        def terminate_distro(self) -> None:
            self.terminated = True
            self.running = False
            self._calls.append("terminate")

        def boot_distro(self, *, user: str, timeout: int = 0):
            self.running = True
            self._calls.append("boot")
            return subprocess.CompletedProcess([], 0, b"", b"")

        def running_distributions(self) -> list[str]:
            self._calls.append("running")
            return [self.distro] if self.running else []

        def run_status_raw(self, label: str):
            self._calls.append(label)
            if self.start_on_status:
                self.running = True
            if label.startswith("status-cold-"):
                rows = self.cold_rows
                if rows is None:
                    rows = [
                        {
                            "client_id": client_id,
                            "scope": f"wsl:{self.distro}",
                            "installed": True,
                        }
                        for client_id in wsl.CLIENT_IDS
                    ]
            else:
                rows = self.status_rows
            return subprocess.CompletedProcess(
                ["alloto-desktop", "status"],
                0,
                json.dumps(_status_report(rows)).encode("utf-8"),
                b"",
            )

        def _hosted_env(self, port: int) -> dict[str, str]:
            return {}

        def registered(self) -> list[dict]:
            return [{"name": self.distro, "version": 2}]

    def _patch_case(self):
        return unittest_mock.patch.multiple(
            wsl,
            official=unittest_mock.Mock(
                _write_private=lambda path, data: path.write_bytes(data),
                HostedRoot=wsl.official.HostedRoot,
                AcceptanceError=wsl.official.AcceptanceError,
                require_hosted_windows=wsl.official.require_hosted_windows,
                fixture_files=wsl.official.fixture_files,
                empty_mcp_bytes=wsl.official.empty_mcp_bytes,
                client_argv=wsl.official.client_argv,
                CODEX_EVENT_POLICY=wsl.official.CODEX_EVENT_POLICY,
                safe_output_lines=wsl.official.safe_output_lines,
                profile_snapshot=wsl.official.profile_snapshot,
            ),
        )

    def _lane(self, **kwargs) -> "CaseLogicTests.FakeLane":
        lane = self.FakeLane(**kwargs)
        lane.port = None
        return lane

    def test_cold_discovery_finds_both_clients_before_configure(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lane = self._lane()
            lane.proof = Path(temp)
            lane.root = SimpleNamespace(root=Path(temp))
            lane.alloto_binary = Path("alloto-desktop")
            with self._patch_case():
                summary = lane.cold_discovery_case()
        self.assertTrue(lane.running)
        self.assertIn("status-cold-1", lane._calls)
        self.assertIn("Cold discovery", summary[0])
        self.assertNotIn("configure", lane._calls)

    def test_cold_discovery_requires_both_pinned_clients(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lane = self._lane(
                cold_rows=[
                    {
                        "client_id": "claude-code",
                        "scope": f"wsl:{self._lane().distro}",
                        "installed": True,
                    }
                ]
            )
            lane.proof = Path(temp)
            lane.root = SimpleNamespace(root=Path(temp))
            lane.alloto_binary = Path("alloto-desktop")
            with (
                self._patch_case(),
                unittest_mock.patch.object(wsl, "COLD_DISCOVERY_MAX_ATTEMPTS", 1),
                unittest_mock.patch.object(wsl, "COLD_DISCOVERY_TIMEOUT_SECONDS", 0),
            ):
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    lane.cold_discovery_case()
        self.assertEqual(str(caught.exception), "cold_discovery_missing_codex")

    def test_stopped_status_no_start_passes_without_transition_races(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lane = self._lane()
            lane.proof = Path(temp)
            lane.root = SimpleNamespace(root=Path(temp))
            lane.alloto_binary = Path("alloto-desktop")
            with (
                self._patch_case(),
                unittest_mock.patch.object(wsl.time, "sleep", return_value=None),
            ):
                summary = lane.stopped_status_no_start_case()
        self.assertTrue(lane.terminated)
        self.assertIn("status-stopped", lane._calls)
        self.assertNotIn("boot", lane._calls)
        self.assertIn("Stopped no-start", summary[0])

    def test_stopped_status_fails_if_its_run_starts_the_distro(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            lane = self._lane(start_on_status=True)
            lane.proof = Path(temp)
            lane.root = SimpleNamespace(root=Path(temp))
            lane.alloto_binary = Path("alloto-desktop")
            with (
                self._patch_case(),
                unittest_mock.patch.object(wsl.time, "sleep", return_value=None),
            ):
                with self.assertRaises(wsl.WslAcceptanceError) as caught:
                    lane.stopped_status_no_start_case()
        self.assertEqual(str(caught.exception), "stopped_fixture_started_by_passive_status")

    def test_main_case_undo_restores_even_after_client_failure(self) -> None:
        lane = wsl.WslAcceptance.__new__(wsl.WslAcceptance)
        lane.distro = wsl.make_distro_name("Ab12cd")
        files = {"settings.json": b"original"}
        store = {"settings.json": b"original"}
        calls: list[str] = []

        def place_normal_fixture(client_id: str):
            return files, f"{wsl.FIXTURE_HOME}/.claude"

        def configure(client_id: str, distro: str) -> None:
            calls.append("configure")
            store["settings.json"] = b"managed"

        def verify_managed(client_id: str, *, read, mode=None) -> None:
            calls.append("verify")

        def run_client(client_id: str) -> str:
            calls.append("request")
            raise wsl.WslAcceptanceError("claude-code_client_request_failed")

        def undo(client_id: str, distro: str) -> None:
            calls.append("undo")
            store["settings.json"] = b"original"

        lane.place_normal_fixture = place_normal_fixture  # type: ignore[method-assign]
        lane.configure = configure  # type: ignore[method-assign]
        lane.verify_managed = verify_managed  # type: ignore[method-assign]
        lane.run_client = run_client  # type: ignore[method-assign]
        lane.undo = undo  # type: ignore[method-assign]
        lane._distro = lambda: lane.distro  # type: ignore[method-assign]
        lane._wsl_gateway_rows = lambda: []  # type: ignore[method-assign]
        lane.wsl_read = lambda path: store[Path(path).name]  # type: ignore[method-assign]
        lane.wsl_mode = lambda path: "600"  # type: ignore[method-assign]
        lane.wsl_list_dir = lambda path: {"settings.json"}  # type: ignore[method-assign]
        lane.start_wsl_gateway = lambda: calls.append("gateway")  # type: ignore[method-assign]

        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            lane.main_client_case(
                "claude-code", bootstrap_configure=False, bootstrap_undo=False
            )
        self.assertEqual(str(caught.exception), "claude-code_client_request_failed")
        self.assertEqual(calls, ["configure", "gateway", "verify", "request", "undo"])
        self.assertEqual(store["settings.json"], b"original")


    def test_main_case_ignores_client_files_but_catches_alloto_leftovers(self) -> None:
        def run(leftover: str | None) -> None:
            lane = wsl.WslAcceptance.__new__(wsl.WslAcceptance)
            lane.distro = wsl.make_distro_name("Ab12cd")
            listing = {"settings.json"}
            lane.place_normal_fixture = lambda client_id: (  # type: ignore[method-assign]
                {"settings.json": b"original"},
                f"{wsl.FIXTURE_HOME}/.claude",
            )
            lane.configure = lambda *_: None  # type: ignore[method-assign]
            lane.verify_managed = lambda *_, **__: None  # type: ignore[method-assign]
            lane.run_client = lambda _: listing.add("projects")  # type: ignore[method-assign]
            lane.undo = lambda *_: listing.update({leftover} - {None})  # type: ignore[method-assign]
            lane._distro = lambda: lane.distro  # type: ignore[method-assign]
            lane._wsl_gateway_rows = lambda: []  # type: ignore[method-assign]
            lane.assert_client_gateway_evidence = lambda *_: [1]  # type: ignore[method-assign]
            lane.wsl_read = lambda path: b"original"  # type: ignore[method-assign]
            lane.wsl_mode = lambda path: "600"  # type: ignore[method-assign]
            lane.wsl_list_dir = lambda path: set(listing)  # type: ignore[method-assign]
            lane.start_wsl_gateway = lambda: None  # type: ignore[method-assign]
            lane.main_client_case(
                "claude-code", bootstrap_configure=False, bootstrap_undo=False
            )

        run(None)
        with self.assertRaises(wsl.WslAcceptanceError) as caught:
            run(".settings.json.alloto")
        self.assertIn(".settings.json.alloto", str(caught.exception))


class NodeGatewayTests(unittest.TestCase):
    def test_gateway_script_serves_authenticated_sse_and_records_no_key(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        script = VERIFY_DIR / "wsl_gateway.mjs"
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            state = root / "state.json"
            evidence = root / "evidence.jsonl"
            config = root / "config.json"
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = int(probe.getsockname()[1])
            config.write_text(
                json.dumps(
                    {
                        "port": port,
                        "apiKey": KEY,
                        "model": wsl.SUPPORTED_MODEL,
                        "outputText": wsl.loopback.TEST_OUTPUT_TEXT,
                        "stateFile": str(state),
                        "evidenceFile": str(evidence),
                    }
                ),
                encoding="utf-8",
            )
            process = subprocess.Popen(
                [node, str(script), str(config)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 10
                while not state.exists() and time.monotonic() < deadline:
                    self.assertIsNone(process.poll(), "gateway exited before ready")
                    time.sleep(0.05)
                self.assertTrue(state.exists(), "gateway did not become ready")
                self.assertTrue(json.loads(state.read_text(encoding="utf-8"))["ready"])

                def request(method: str, path: str, body: bytes | None, token: str | None):
                    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                    headers = {"Content-Type": "application/json"}
                    if token is not None:
                        headers["Authorization"] = f"Bearer {token}"
                    connection.request(method, path, body=body, headers=headers)
                    response = connection.getresponse()
                    data = response.read()
                    status = response.status
                    connection.close()
                    return status, data

                status, data = request("GET", "/v1/models", None, KEY)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(data)["data"][0]["id"], wsl.SUPPORTED_MODEL)

                body = json.dumps({"model": wsl.SUPPORTED_MODEL, "messages": []}).encode()
                status, _ = request("POST", "/v1/messages", body, "wrong-key")
                self.assertEqual(status, 401)
                status, data = request("POST", "/v1/messages", body, KEY)
                self.assertEqual(status, 200)
                self.assertIn(wsl.loopback.TEST_OUTPUT_TEXT.encode(), data)
                self.assertIn(b"event: message_stop", data)
                response_body = json.dumps({"model": wsl.SUPPORTED_MODEL, "input": "hi"}).encode()
                status, data = request("POST", "/v1/responses", response_body, KEY)
                self.assertEqual(status, 200)
                self.assertIn(b"event: response.completed", data)
                rows = [json.loads(line) for line in evidence.read_text(encoding="utf-8").splitlines()]
                self.assertEqual([row["status"] for row in rows], [200, 401, 200, 200])
                self.assertEqual([row["rejected"] for row in rows], [None, "auth", None, None])
                self.assertNotIn(KEY, evidence.read_text(encoding="utf-8"))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


class ProcessTraceScriptTests(unittest.TestCase):
    def test_trace_script_watches_wsl_process_starts_and_waits_for_stop(self) -> None:
        script = wsl._PROCESS_TRACE_SCRIPT
        self.assertIn("Win32_ProcessStartTrace", script)
        self.assertIn("ProcessName LIKE 'wsl%'", script)
        self.assertIn("$ReadyPath", script)
        self.assertIn("$StopPath", script)
        self.assertIn("$EventsPath", script)


if __name__ == "__main__":
    unittest.main()
