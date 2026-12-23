"""Static tests for the D3 packaging prototype.

These tests never run cargo, cargo-packager, the app, or any network call. They
exercise the pinned-config contract and inspect the committed scripts/workflow
for the safety properties the slice promises.
"""

from __future__ import annotations

import copy
import importlib.util
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[3]
CHECKER = REPO_ROOT / "scripts" / "release" / "check-packaging-config.py"
MAC_CONFIG = REPO_ROOT / "packaging" / "macos" / "Packager.toml"
WIN_CONFIG = REPO_ROOT / "packaging" / "windows" / "Packager.toml"
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-packaging-prototype.yml"


def load_checker():
    spec = importlib.util.spec_from_file_location("alloto_packaging_checker", CHECKER)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


CHECKER_MODULE = load_checker()


def load(path: Path) -> dict:
    return tomllib.loads(path.read_text(encoding="utf-8"))


def errors_for(module, check, cfg: dict) -> list[str]:
    result = module.Result()
    if check == "common":
        module.check_common("macos", copy.deepcopy(cfg), "0.1.0", result)
    elif check == "macos":
        module.check_macos(copy.deepcopy(cfg), result)
    else:
        module.check_windows(copy.deepcopy(cfg), result)
    return result.errors


class CommittedConfigTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "symlink fixtures require Windows privileges")
    def test_rejects_redirected_config_and_ancestors(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            repo = root / "repo"
            (repo / "scripts" / "release").mkdir(parents=True)
            for source in CHECKER.parent.glob("*.py"):
                shutil.copy(source, repo / "scripts" / "release")
            shutil.copy(REPO_ROOT / "Cargo.toml", repo)
            shutil.copytree(REPO_ROOT / "packaging", repo / "packaging")
            for index, name in enumerate(("packaging/macos/Packager.toml", "packaging/macos", "target")):
                with self.subTest(name=name):
                    path = repo / name
                    outside = root / f"outside-{index}"
                    if name == "target":
                        path.mkdir()
                    path.rename(outside)
                    path.symlink_to(outside, target_is_directory=outside.is_dir())
                    result = subprocess.run(
                        [sys.executable, str(repo / "scripts" / "release" / CHECKER.name)],
                        capture_output=True, text=True,
                    )
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("redirected", result.stderr)
                    path.unlink()
                    outside.rename(path)

    def test_checker_passes_on_committed_configs(self):
        completed = subprocess.run(
            [sys.executable, str(CHECKER)],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("PASS", completed.stdout)

    def test_macos_config_contract(self):
        cfg = load(MAC_CONFIG)
        self.assertEqual(cfg["formats"], ["app", "dmg"])
        self.assertEqual(cfg["macos"]["minimumSystemVersion"], "12.0")
        self.assertEqual(cfg["productName"], "Alloto")
        self.assertEqual(cfg["identifier"], "ai.alloto.desktop")
        self.assertEqual(cfg["name"], "alloto-desktop")

    def test_windows_config_is_per_user_nsis(self):
        cfg = load(WIN_CONFIG)
        self.assertEqual(cfg["formats"], ["nsis"])
        self.assertEqual(cfg["nsis"]["installMode"], "currentUser")
        self.assertEqual(cfg["nsis"]["compression"], "lzma")
        self.assertEqual(cfg["name"], "alloto-desktop")

    def test_raw_configs_have_no_signing_or_hook_material(self):
        for path in (MAC_CONFIG, WIN_CONFIG):
            text = path.read_text(encoding="utf-8").lower()
            # Comments may say "no signing identity"; the parsed contract above
            # already rejects those keys. This only checks for literal key
            # material and secret-looking values.
            for marker in ("-----begin", "private key", "minisign secret"):
                self.assertNotIn(marker, text, f"{path} unexpectedly contains {marker}")


class MutationTests(unittest.TestCase):
    def test_version_must_match_workspace(self):
        cfg = load(MAC_CONFIG)
        cfg["version"] = "9.9.9"
        self.assertTrue(any("workspace.package.version" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_absolute_out_dir_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "/tmp/anywhere"
        self.assertTrue(any("absolute path" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_out_dir_escaping_target_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "../../../elsewhere"
        self.assertTrue(any("escapes packaging attempt" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_out_dir_spelling_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["outDir"] = "./out"
        self.assertTrue(any("outDir must be exactly" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_binaries_dir_spelling_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["binariesDir"] = "./bin"
        self.assertTrue(any("binariesDir must be exactly" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_unknown_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["surprise"] = True
        self.assertTrue(any("unknown" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_hook_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["beforePackagingCommand"] = "curl example.invalid"
        self.assertTrue(any("must not set" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_secret_marker_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["description"] = "-----BEGIN PRIVATE KEY-----"
        self.assertTrue(any("secret marker" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_macos_minimum_is_pinned(self):
        cfg = load(MAC_CONFIG)
        cfg["macos"]["minimumSystemVersion"] = "11.0"
        self.assertTrue(any("minimumSystemVersion" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_macos_formats_are_exact(self):
        cfg = load(MAC_CONFIG)
        cfg["formats"] = ["dmg"]
        self.assertTrue(any("formats must be exactly" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_windows_install_mode_is_per_user(self):
        cfg = load(WIN_CONFIG)
        cfg["nsis"]["installMode"] = "perMachine"
        self.assertTrue(any("currentUser" in e for e in errors_for(CHECKER_MODULE, "windows", cfg)))

    def test_name_must_be_explicit(self):
        cfg = load(MAC_CONFIG)
        del cfg["name"]
        self.assertTrue(any("name must be 'alloto-desktop'" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_extra_schema_valid_macos_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["macos"]["frameworks"] = []
        self.assertTrue(any("unexpected key 'frameworks'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_dmg_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["dmg"]["background"] = "background.png"
        self.assertTrue(any("unexpected key 'background'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_position_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["dmg"]["windowPosition"] = {"x": 0, "y": 0}
        self.assertTrue(any("unexpected key 'windowPosition'" in e for e in errors_for(CHECKER_MODULE, "macos", cfg)))

    def test_extra_schema_valid_nsis_key_is_rejected(self):
        cfg = load(WIN_CONFIG)
        cfg["nsis"]["template"] = "installer.nsi"
        self.assertTrue(any("unexpected key 'template'" in e for e in errors_for(CHECKER_MODULE, "windows", cfg)))

    def test_target_triple_override_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["targetTriple"] = "x86_64-apple-darwin"
        self.assertTrue(any("must not set" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))

    def test_extra_binary_key_is_rejected(self):
        cfg = load(MAC_CONFIG)
        cfg["binaries"][0]["args"] = ["--help"]
        self.assertTrue(any("unexpected key 'args'" in e for e in errors_for(CHECKER_MODULE, "common", cfg)))


class PayloadEvidenceTests(unittest.TestCase):
    def test_updater_payload_names_cover_all_four_matrix_targets(self):
        expected = {
            "macos-arm64": ("macos", "Alloto_0.1.0_aarch64.app.tar.gz"),
            "macos-x64": ("macos", "Alloto_0.1.0_x64.app.tar.gz"),
            "windows-x64": ("windows", "alloto-desktop_0.1.0_x64-setup.exe"),
            "windows-arm64": ("windows", "alloto-desktop_0.1.0_arm64-setup.exe"),
        }
        self.assertEqual(set(CHECKER_MODULE.MATRIX_TARGETS), set(expected))
        for target, (label, name) in expected.items():
            self.assertEqual(CHECKER_MODULE.MATRIX_TARGETS[target][0], label)
            arch = CHECKER_MODULE.MATRIX_TARGETS[target][1]
            self.assertEqual(CHECKER_MODULE.updater_payload_name(label, "0.1.0", arch), name)

    def test_observed_payload_must_be_nonempty_and_within_the_configured_ceiling(self):
        with tempfile.TemporaryDirectory() as tmp:
            payload = Path(tmp).resolve() / "payload"
            payload.write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "is empty"):
                CHECKER_MODULE.verify_payload_size(payload)
            payload.write_bytes(b"0123456789")
            with patch.object(CHECKER_MODULE, "CONFIGURED_UPDATER_MAX_BYTES", 10):
                self.assertEqual(CHECKER_MODULE.verify_payload_size(payload), 10)
                payload.write_bytes(b"0123456789a")
                with self.assertRaisesRegex(ValueError, "above the configured 10 byte"):
                    CHECKER_MODULE.verify_payload_size(payload)

    def test_markdown_keeps_configured_contract_and_observed_bytes_separate(self):
        cfg = {"macos": {"minimumSystemVersion": "12.0"}}
        text = CHECKER_MODULE.payload_evidence_markdown(
            "macos-arm64", "macos", cfg, Path("Alloto_0.1.0_aarch64.app.tar.gz"), 1234, "a" * 64
        )
        configured = text.index("#### Configured contract")
        observed = text.index("#### Observed in this run")
        self.assertLess(configured, observed)
        self.assertIn("128 MiB", text[configured:observed])
        self.assertIn("12.0", text[configured:observed])
        self.assertNotIn("bytes: 1234", text[configured:observed])
        self.assertIn("bytes: 1234", text[observed:])
        self.assertIn("nothing was installed", text[observed:])

    def test_markdown_reports_verified_host_and_never_claims_native_for_cross(self):
        cfg = {"macos": {"minimumSystemVersion": "12.0"}}
        cross = CHECKER_MODULE.payload_evidence_markdown(
            "macos-arm64", "macos", cfg, Path("Alloto_0.1.0_aarch64.app.tar.gz"),
            1234, "a" * 64, host_arch="x86_64",
        )
        self.assertIn("- target: macos-arm64 (aarch64 package)", cross)
        self.assertIn("- build host: x86_64 (verified on this macOS runner)", cross)
        self.assertIn("- native: false", cross)
        self.assertNotIn("native aarch64", cross)
        native = CHECKER_MODULE.payload_evidence_markdown(
            "macos-x64", "macos", cfg, Path("Alloto_0.1.0_x64.app.tar.gz"),
            1234, "a" * 64, host_arch="x86_64",
        )
        self.assertIn("- native: true", native)

    def test_verified_host_arch_must_match_the_hosted_runner(self):
        with patch.object(CHECKER_MODULE.sys, "platform", "darwin"), \
                patch.object(CHECKER_MODULE.subprocess, "check_output",
                             return_value="0\n"), \
                patch.dict(CHECKER_MODULE.os.environ,
                           {"GITHUB_ACTIONS": "true", "RUNNER_ARCH": "X64"}):
            self.assertEqual(CHECKER_MODULE.verified_macos_host_arch(), "x86_64")
        with patch.object(CHECKER_MODULE.sys, "platform", "darwin"), \
                patch.object(CHECKER_MODULE.subprocess, "check_output",
                             return_value="0\n"), \
                patch.dict(CHECKER_MODULE.os.environ,
                           {"GITHUB_ACTIONS": "true", "RUNNER_ARCH": "ARM64"}):
            with self.assertRaisesRegex(ValueError, "does not match the verified"):
                CHECKER_MODULE.verified_macos_host_arch()

    def test_verify_payload_summary_reports_intel_cross_without_a_native_claim(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            out = stage / "macos-demo" / "out"
            out.mkdir(parents=True)
            (out / "Alloto_0.1.0_aarch64.app.tar.gz").write_bytes(b"payload")
            summary = Path(tmp).resolve() / "summary.md"
            with patch.object(CHECKER_MODULE, "STAGE_ROOT", stage), \
                    patch.object(CHECKER_MODULE.sys, "platform", "darwin"), \
                    patch.object(CHECKER_MODULE, "verified_macos_host_arch",
                                 return_value="x86_64"):
                CHECKER_MODULE.verify_payload("macos-arm64", summary)
            text = summary.read_text(encoding="utf-8")
            self.assertIn("- build host: x86_64 (verified on this macOS runner)", text)
            self.assertIn("- native: false", text)
            self.assertNotIn("native aarch64", text)

    def test_verify_payload_requires_exactly_one_fresh_attempt(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            stage.mkdir(parents=True)
            with patch.object(CHECKER_MODULE, "STAGE_ROOT", stage):
                with self.assertRaisesRegex(ValueError, "found 0"):
                    CHECKER_MODULE.find_packaging_attempt("macos")
                first = stage / "macos-first"
                (first / "out").mkdir(parents=True)
                self.assertEqual(CHECKER_MODULE.find_packaging_attempt("macos"), first.resolve())
                second = stage / "macos-second"
                (second / "out").mkdir(parents=True)
                with self.assertRaisesRegex(ValueError, "found 2"):
                    CHECKER_MODULE.find_packaging_attempt("macos")

    def test_verify_payload_appends_observed_evidence_and_rejects_oversize(self):
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            out = stage / "macos-demo" / "out"
            out.mkdir(parents=True)
            payload = out / "Alloto_0.1.0_aarch64.app.tar.gz"
            payload.write_bytes(b"payload")
            summary = Path(tmp).resolve() / "summary.md"
            with patch.object(CHECKER_MODULE, "STAGE_ROOT", stage):
                CHECKER_MODULE.verify_payload("macos-arm64", summary)
                text = summary.read_text(encoding="utf-8")
                self.assertIn("Updater payload evidence: macos-arm64", text)
                self.assertIn("bytes: 7", text)
                self.assertIn("128 MiB", text)
                with patch.object(CHECKER_MODULE, "CONFIGURED_UPDATER_MAX_BYTES", 5):
                    with self.assertRaisesRegex(ValueError, "above the configured 5 byte"):
                        CHECKER_MODULE.verify_payload("macos-arm64", summary)


class RunnerTests(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_fresh_native_input_and_direct_pinned_argv_leave_old_output_alone(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            previous = stage / "macos" / "keep.txt"
            previous.parent.mkdir(parents=True)
            previous.write_text("preexisting")
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")
            calls = []

            def run(argv, **kwargs):
                calls.append(argv[0])
                if argv[0] == cargo:
                    self.assertEqual(argv[argv.index("--target") + 1], "aarch64-apple-darwin")
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "aarch64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh helper")
                elif argv[0] == packager:
                    base = kwargs["cwd"]
                    self.assertEqual(argv, [packager, "--config", base / "Packager.toml",
                                            "--formats", "app,dmg", "--target", "aarch64-apple-darwin"])
                    self.assertEqual(base.parent, stage)
                    self.assertEqual((base / "bin/alloto-desktop").read_bytes(), b"fresh build")
                    self.assertEqual((base / "bin/alloto-update-helper").read_bytes(), b"fresh helper")
                    self.assertEqual(list((base / "out").iterdir()), [])
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage), patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  patch.object(runner.subprocess, "check_output", return_value="1\n"),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary") as verify):
                with self.assertRaisesRegex(ValueError, "expected DMG was not produced"):
                    runner.package("macos")
                exe, machine, _ = verify.call_args_list[0].args
                self.assertEqual((exe.read_bytes(), machine), (b"fresh build", "arm64"))
                helper, helper_machine, _ = verify.call_args_list[1].args
                self.assertEqual((helper.read_bytes(), helper_machine), (b"fresh helper", "arm64"))
                # Even a link to an empty directory installed after the build/D0 check is unsafe.
                outside = Path(tmp).resolve() / "outside"
                outside.mkdir()

                def redirect_output(exe, *_):
                    out = exe.parents[1] / "out"
                    if not out.is_symlink():
                        out.rmdir()
                        out.symlink_to(outside, target_is_directory=True)

                verify.side_effect = redirect_output
                with self.assertRaisesRegex(ValueError, "redirected path"):
                    runner.package("macos")
                self.assertEqual(list(outside.iterdir()), [])
            self.assertEqual(calls, [cargo, packager, cargo])
            self.assertEqual(previous.read_text(), "preexisting")

    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_package_stages_architecture_specific_updater_archive(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")

            def run(argv, **kwargs):
                if argv[0] == cargo:
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "aarch64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh helper")
                elif argv[0] == packager:
                    out = kwargs["cwd"] / "out"
                    app = out / "Alloto.app/Contents/MacOS"
                    app.mkdir(parents=True)
                    (app / "alloto-desktop").write_bytes(b"fresh build")
                    (app / "alloto-update-helper").write_bytes(b"fresh helper")
                    (app / "alloto-update-helper").chmod(0o700)
                    (out / "Alloto_0.1.0_aarch64.dmg").write_bytes(b"dmg")
                elif argv[0] == "/usr/bin/tar":
                    kwargs["stdout"].write(b"archive")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage), patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  patch.object(runner.subprocess, "check_output", return_value="1\n"),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary")):
                runner.package("macos")
            archives = list(stage.glob("macos-*/out/*.app.tar.gz"))
            self.assertEqual([path.name for path in archives], ["Alloto_0.1.0_aarch64.app.tar.gz"])
            self.assertEqual(archives[0].read_bytes(), b"archive")
            self.assertFalse((archives[0].parent / "Alloto.app.tar.gz").exists())

    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_explicit_arm64_target_cross_builds_on_the_intel_host(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")
            commands = []

            def run(argv, **kwargs):
                commands.append(argv)
                if argv[0] == cargo:
                    self.assertEqual(argv[argv.index("--target") + 1], "aarch64-apple-darwin")
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "aarch64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh arm cross build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh arm cross helper")
                elif argv[0] == packager:
                    base = kwargs["cwd"]
                    self.assertEqual(
                        argv,
                        [packager, "--config", base / "Packager.toml",
                         "--formats", "app,dmg", "--target", "aarch64-apple-darwin"],
                    )
                    out = base / "out"
                    app = out / "Alloto.app/Contents/MacOS"
                    app.mkdir(parents=True)
                    (app / "alloto-desktop").write_bytes(b"fresh arm cross build")
                    (app / "alloto-update-helper").write_bytes(b"fresh arm cross helper")
                    (app / "alloto-update-helper").chmod(0o700)
                    (out / "Alloto_0.1.0_aarch64.dmg").write_bytes(b"dmg")
                elif argv[0] == "/usr/bin/tar":
                    kwargs["stdout"].write(b"archive")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage),
                  patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  # The explicit target must not consult the host architecture.
                  patch.object(runner.subprocess, "check_output",
                               side_effect=AssertionError("host architecture probe")),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary") as verify):
                runner.package("macos", target_arch="arm64")
            exe, machine, _ = verify.call_args_list[0].args
            self.assertEqual((exe.read_bytes(), machine), (b"fresh arm cross build", "arm64"))
            helper, helper_machine, _ = verify.call_args_list[1].args
            self.assertEqual((helper.read_bytes(), helper_machine), (b"fresh arm cross helper", "arm64"))
            archives = list(stage.glob("macos-*/out/*.app.tar.gz"))
            self.assertEqual([path.name for path in archives],
                             ["Alloto_0.1.0_aarch64.app.tar.gz"])
            self.assertTrue(list(stage.glob("macos-*/out/Alloto_0.1.0_aarch64.dmg")))
            self.assertEqual(
                [argv[0] for argv in commands if argv[0] in (cargo, packager)],
                [cargo, packager],
            )

    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_source_only_native_x86_64_skips_the_unused_dmg(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")
            commands = []

            def run(argv, **kwargs):
                commands.append(argv)
                if argv[0] == cargo:
                    self.assertEqual(argv[argv.index("--target") + 1], "x86_64-apple-darwin")
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "x86_64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh x86_64 build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh x86_64 helper")
                elif argv[0] == packager:
                    base = kwargs["cwd"]
                    self.assertEqual(
                        argv,
                        [packager, "--config", base / "Packager.toml",
                         "--formats", "app", "--target", "x86_64-apple-darwin"],
                    )
                    out = base / "out"
                    app = out / "Alloto.app/Contents/MacOS"
                    app.mkdir(parents=True)
                    (app / "alloto-desktop").write_bytes(b"fresh x86_64 build")
                    (app / "alloto-update-helper").write_bytes(b"fresh x86_64 helper")
                    (app / "alloto-update-helper").chmod(0o700)
                elif argv[0] == "/usr/bin/tar":
                    kwargs["stdout"].write(b"archive")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage),
                  patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  # The native x86_64 host is not the Intel-to-ARM cross target.
                  patch.object(runner.subprocess, "check_output", return_value=""),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary") as verify):
                runner.package("macos", source_only=True)
            exe, machine, _ = verify.call_args_list[0].args
            self.assertEqual((exe.read_bytes(), machine), (b"fresh x86_64 build", "x86_64"))
            helper, helper_machine, _ = verify.call_args_list[1].args
            self.assertEqual((helper.read_bytes(), helper_machine), (b"fresh x86_64 helper", "x86_64"))
            self.assertFalse(list(stage.glob("macos-*/out/*.dmg")))
            archives = list(stage.glob("macos-*/out/*.app.tar.gz"))
            self.assertEqual([path.name for path in archives],
                             ["Alloto_0.1.0_x64.app.tar.gz"])
            self.assertEqual(archives[0].read_bytes(), b"archive")
            self.assertEqual(
                [argv[0] for argv in commands if argv[0] in (cargo, packager)],
                [cargo, packager],
            )

    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_source_only_intel_to_arm_cross_skips_the_unused_dmg(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")
            commands = []

            def run(argv, **kwargs):
                commands.append(argv)
                if argv[0] == cargo:
                    self.assertEqual(argv[argv.index("--target") + 1], "aarch64-apple-darwin")
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "aarch64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh arm cross build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh arm cross helper")
                elif argv[0] == packager:
                    base = kwargs["cwd"]
                    self.assertEqual(
                        argv,
                        [packager, "--config", base / "Packager.toml",
                         "--formats", "app", "--target", "aarch64-apple-darwin"],
                    )
                    out = base / "out"
                    app = out / "Alloto.app/Contents/MacOS"
                    app.mkdir(parents=True)
                    (app / "alloto-desktop").write_bytes(b"fresh arm cross build")
                    (app / "alloto-update-helper").write_bytes(b"fresh arm cross helper")
                    (app / "alloto-update-helper").chmod(0o700)
                elif argv[0] == "/usr/bin/tar":
                    kwargs["stdout"].write(b"archive")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage),
                  patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  # The Intel x86_64 host is the only source-only producer; the
                  # explicit ARM target is its one permitted cross direction.
                  patch.object(runner.subprocess, "check_output", return_value=""),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary") as verify):
                runner.package("macos", source_only=True, target_arch="arm64")
            exe, machine, _ = verify.call_args_list[0].args
            self.assertEqual((exe.read_bytes(), machine), (b"fresh arm cross build", "arm64"))
            helper, helper_machine, _ = verify.call_args_list[1].args
            self.assertEqual((helper.read_bytes(), helper_machine), (b"fresh arm cross helper", "arm64"))
            self.assertFalse(list(stage.glob("macos-*/out/*.dmg")))
            archives = list(stage.glob("macos-*/out/*.app.tar.gz"))
            self.assertEqual([path.name for path in archives],
                             ["Alloto_0.1.0_aarch64.app.tar.gz"])
            self.assertEqual(archives[0].read_bytes(), b"archive")
            self.assertEqual(
                [argv[0] for argv in commands if argv[0] in (cargo, packager)],
                [cargo, packager],
            )

    def test_explicit_target_is_regular_macos_only(self):
        for argv, expected in (
            (["--package", "windows", "--target-arch", "arm64"],
             "--target-arch requires --package macos"),
            (["--target-arch", "arm64"], "--target-arch requires --package macos"),
            (["--package", "macos", "--target-arch", "arm64", "--test-endpoint"],
             "cannot be combined with --test-endpoint"),
        ):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, str(CHECKER), *argv],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
        with patch.object(CHECKER_MODULE.sys, "platform", "darwin"):
            with self.assertRaisesRegex(ValueError, "cannot be combined"):
                CHECKER_MODULE.package("macos", target_arch="arm64", test_endpoint=True)

    def test_source_only_is_the_intel_producer_only(self):
        for argv, expected in (
            (["--package", "windows", "--source-only"],
             "--source-only requires --package macos"),
            (["--source-only"], "--source-only requires --package macos"),
            (["--dry-run", "macos", "--source-only"],
             "--source-only requires --package macos"),
            (["--package", "macos", "--source-only", "--test-endpoint"],
             "--source-only cannot be combined with --test-endpoint"),
        ):
            with self.subTest(argv=argv):
                result = subprocess.run(
                    [sys.executable, str(CHECKER), *argv],
                    capture_output=True, text=True, check=False,
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
        with patch.object(CHECKER_MODULE.sys, "platform", "darwin"):
            with self.assertRaisesRegex(ValueError, "cannot be combined with --test-endpoint"):
                CHECKER_MODULE.package("macos", source_only=True, test_endpoint=True)
            with patch.object(CHECKER_MODULE, "packager_executable",
                              return_value=Path("/fixture/cargo-packager")), patch.object(
                CHECKER_MODULE.subprocess, "check_output", return_value="1\n"):
                with self.assertRaisesRegex(ValueError, "Intel x86_64 producer"):
                    CHECKER_MODULE.package("macos", source_only=True)
                with self.assertRaisesRegex(ValueError, "Intel x86_64 producer"):
                    CHECKER_MODULE.package("macos", source_only=True, target_arch="arm64")

    @unittest.skipIf(sys.platform == "win32", "POSIX harness for macOS package flow")
    def test_test_endpoint_package_builds_the_explicit_feature_without_an_archive(self):
        runner = CHECKER_MODULE
        with tempfile.TemporaryDirectory() as tmp:
            stage = Path(tmp).resolve() / "target" / "packager"
            packager = Path("/fixture/cargo-packager")
            cargo = Path("/fixture/cargo")
            commands = []

            def run(argv, **kwargs):
                commands.append(argv)
                if argv[0] == cargo:
                    self.assertIn("--features", argv)
                    self.assertEqual(
                        argv[argv.index("--features") + 1], "alloto-desktop/test-endpoint"
                    )
                    build = argv[argv.index("--target-dir") + 1]
                    exe = build / "aarch64-apple-darwin/release/alloto-desktop"
                    exe.parent.mkdir(parents=True)
                    exe.write_bytes(b"fresh build")
                    (exe.parent / "alloto-update-helper").write_bytes(b"fresh helper")
                elif argv[0] == packager:
                    out = kwargs["cwd"] / "out"
                    app = out / "Alloto.app/Contents/MacOS"
                    app.mkdir(parents=True)
                    (app / "alloto-desktop").write_bytes(b"fresh build")
                    (app / "alloto-update-helper").write_bytes(b"fresh helper")
                    (app / "alloto-update-helper").chmod(0o700)
                    (out / "Alloto_0.1.0_aarch64.dmg").write_bytes(b"dmg")
                else:
                    self.fail(f"unexpected command: {argv}")

            with (patch.object(runner, "STAGE_ROOT", stage), patch.object(runner.sys, "platform", "darwin"),
                  patch.object(runner, "executable", return_value=cargo),
                  patch.object(runner, "packager_executable", return_value=packager),
                  patch.object(runner.subprocess, "check_output", return_value="1\n"),
                  patch.object(runner.subprocess, "run", side_effect=run),
                  patch.object(runner, "verify_macos_binary")):
                runner.package("macos", test_endpoint=True)
            dmg = list(stage.glob("macos-*/out/Alloto_0.1.0_aarch64-test-endpoint.dmg"))
            self.assertEqual(len(dmg), 1)
            self.assertFalse(list(stage.glob("macos-*/out/Alloto_0.1.0_aarch64.dmg")))
            self.assertFalse(list(stage.glob("macos-*/out/*.app.tar.gz")))
            self.assertEqual(
                [argv[0] for argv in commands if argv[0] in (cargo, packager)],
                [cargo, packager],
            )

    def test_test_endpoint_packaging_is_macos_only(self):
        with patch.object(CHECKER_MODULE.sys, "platform", "win32"), patch.object(
            CHECKER_MODULE, "executable"
        ):
            with self.assertRaisesRegex(ValueError, "macOS-only"):
                CHECKER_MODULE.package("windows", test_endpoint=True)

    def test_wrong_or_fat_mach_o_is_rejected_before_the_d0_check(self):
        for reported in ("x86_64", "x86_64 arm64"):
            with self.subTest(reported=reported), patch.object(CHECKER_MODULE.subprocess, "check_output", return_value=reported):
                with self.assertRaisesRegex(ValueError, "only native Mach-O architecture arm64"):
                    CHECKER_MODULE.verify_macos_binary(Path("fixture"), "arm64", {})

    def test_existing_windows_tool_cache_is_refused_without_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / ".cargo-packager"
            cache.mkdir()
            sentinel = cache / "keep.txt"
            sentinel.write_text("preexisting")
            with self.assertRaisesRegex(ValueError, "move it aside"):
                CHECKER_MODULE.require_absent_cache(cache)
            self.assertEqual(sentinel.read_text(), "preexisting")

class ToolingTextTests(unittest.TestCase):
    def test_no_keygen_or_signing_helper_ships_in_this_slice(self):
        for path in (REPO_ROOT / "scripts" / "release").rglob("*"):
            if not path.is_file() or "tests" in path.parts:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore").lower()
            self.assertNotIn("signer sign", text)
            self.assertNotIn("signer generate", text)

    def test_workflow_is_manual_read_only_and_never_publishes(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertRegex(text, r"(?m)^on:\n  workflow_dispatch:")
        self.assertNotRegex(text, r"(?m)^\s{2}pull_request:")
        self.assertNotRegex(text, r"(?m)^\s{2}schedule:")
        self.assertNotRegex(text, r"(?m)^\s{2}push:")
        self.assertNotRegex(text, r"(?m)^\s*secrets:\s*$")
        self.assertNotRegex(text, r"\$\{\{\s*secrets\.")
        self.assertNotRegex(text, r"(?m)^\s*environment:\s*$")
        self.assertNotRegex(text, r"uses:\s*actions/[^\s]*artifact")
        self.assertNotIn("gh release", text)
        self.assertNotIn("aws s3", text)
        self.assertNotIn("r2.cloudflarestorage", text)
        for label in ("macos-15", "macos-15-intel", "windows-2022", "windows-11-arm"):
            self.assertIn(label, text)
        self.assertNotRegex(text, r"(?m)^\s*runs-on:.*xlarge")
        self.assertNotIn("Add-MpPreference", text)
        self.assertNotIn("Windows Defender", text)
        self.assertIn("setup-python@", text)
        self.assertIn("python scripts/release/check-packaging-config.py", text)
        self.assertIn("--version =0.11.8", text)
        self.assertNotIn("cargo packager", text)

    def test_workflow_verifies_each_matrix_payload_and_summarizes_configured_versus_observed(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(text.count("--verify-payload \"${{ matrix.target }}\""), 2)
        self.assertIn('--github-summary "$GITHUB_STEP_SUMMARY"', text)
        self.assertIn('--github-summary "$env:GITHUB_STEP_SUMMARY"', text)
        self.assertIn("Verify and summarize updater payload (Unix)", text)
        self.assertIn("Verify and summarize updater payload (Windows)", text)
        self.assertNotIn("upload-artifact", text)

    def test_windows_packager_uses_the_single_path_resolver(self):
        text = (REPO_ROOT / "scripts" / "release" / "package-windows.ps1").read_text(encoding="utf-8")
        self.assertIn("resolve-packaging-python.ps1", text)
        self.assertRegex(text, r"(?m)^\$python = Resolve-PackagingPython$")
        # Get-Command reports every match on PATH; taking `.Path` joined them all.
        self.assertNotIn("Get-Command", text)

    def test_resolver_prefers_python_location_and_requires_one_application(self):
        text = (REPO_ROOT / "scripts" / "release" / "resolve-packaging-python.ps1").read_text(encoding="utf-8")
        self.assertLess(text.index("$env:pythonLocation"), text.index("@(Get-Command"))
        self.assertIn("-CommandType Application", text)
        self.assertIn("Test-Path -LiteralPath", text)
        self.assertIn("return $pinned", text)
        self.assertIn("throw", text)

    def test_windows_packaging_prototype_runs_the_inert_interpreter_regression(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertIn("scripts/release/tests/test_package_windows_python.ps1", text)


if __name__ == "__main__":
    unittest.main()
