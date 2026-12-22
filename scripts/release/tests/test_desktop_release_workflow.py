"""Static contract checks for the formal desktop release workflow.

These tests read the workflow text only. They do not dispatch a workflow, call
GitHub, sign, publish, upload, or touch a secret.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
WORKFLOW = REPO_ROOT / ".github" / "workflows" / "desktop-release.yml"


def section(text: str, name: str) -> str:
    marker = f"\n  {name}:\n"
    start = text.index(marker) + len(marker)
    candidates = [
        text.index(f"\n  {other}:\n", start)
        for other in ("preflight", "native", "macos-arm-smoke", "macos-seal", "publish")
        if f"\n  {other}:\n" in text[start:] and text.index(f"\n  {other}:\n", start) > start
    ]
    end = min(candidates) if candidates else len(text)
    return text[start:end]


class DesktopReleaseWorkflowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = WORKFLOW.read_text(encoding="utf-8")

    def test_only_tag_push_and_manual_triggers(self):
        self.assertIn("\non:\n  push:\n    tags:\n      - \"v*\"\n  workflow_dispatch:\n", self.text)
        self.assertNotIn("pull_request:", self.text)
        self.assertNotIn("schedule:", self.text)
        self.assertNotIn("release:\n    types:", self.text)

    def test_concurrency_is_standard_and_never_cancels(self):
        self.assertIn(
            "concurrency:\n  group: desktop-release\n  cancel-in-progress: false\n",
            self.text,
        )
        self.assertNotIn("queue:", self.text)

    def test_exactly_one_environment_of_each_kind(self):
        self.assertEqual(self.text.count("environment: release"), 1)
        self.assertEqual(self.text.count("environment: macos-signing"), 1)
        self.assertIn("environment: release", section(self.text, "publish"))
        self.assertNotIn("environment: release", section(self.text, "macos-seal"))

    def test_sealer_uses_the_single_version_contract_once(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("seal.py \\\n            --single-version \"$VERSION\"", seal)
        self.assertIn("--source \"$SOURCE\"", seal)
        self.assertIn("--out \"$SEALED\"", seal)
        self.assertIn("--scratch \"$SCRATCH\"", seal)
        self.assertNotIn("mkdir -p \"$SEALED\"", seal)
        self.assertIn("trap cleanup EXIT", seal)

    def test_manual_rehearsal_uses_the_existing_generator_unchanged(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("rehearse-release.py", seal)
        self.assertIn("--downloads-out", seal)
        self.assertIn("--downloads-check", seal)
        self.assertIn("if [ \"$IS_RELEASE\" != \"true\" ]; then", seal)

    def test_signed_upload_is_tag_only_and_short_lived(self):
        seal = section(self.text, "macos-seal")
        upload = seal[seal.index("Transfer only the verified signed installers"):]
        upload_only = upload.split("Remove every temporary signed file", 1)[0]
        self.assertIn("if: needs.preflight.outputs.is_release == 'true'", upload_only)
        self.assertIn("retention-days: 1", upload_only)
        self.assertNotIn("alloto-sealed", upload_only)

    def test_publish_uses_the_sibling_helper_and_all_four_stage(self):
        publish = section(self.text, "publish")
        self.assertIn("publish-desktop.py", publish)
        self.assertIn("--stage \"$STAGE\"", publish)
        self.assertIn("--tag \"$TAG\"", publish)
        self.assertIn("--commit \"$SHA\"", publish)
        self.assertIn("--signer \"$SIGNER\"", publish)
        self.assertIn("verify-stage", publish)
        self.assertIn("alloto-update-sign", publish)

    def test_publish_secrets_are_only_in_the_publish_job(self):
        jobs = {
            name: section(self.text, name)
            for name in ("preflight", "native", "macos-arm-smoke", "macos-seal", "publish")
        }
        for name in ("preflight", "native", "macos-arm-smoke", "macos-seal"):
            self.assertNotIn("secrets.R2_", jobs[name])
            self.assertNotIn("secrets.UPDATE_SIGNING_KEY", jobs[name])
        self.assertIn("secrets.R2_ACCESS_KEY_ID", jobs["publish"])
        self.assertIn("secrets.R2_SECRET_ACCESS_KEY", jobs["publish"])
        self.assertIn("secrets.UPDATE_SIGNING_KEY", jobs["publish"])
        self.assertIn("vars.R2_BUCKET", jobs["publish"])

    def test_apple_secrets_are_scoped_to_the_seal_step_only(self):
        seal = section(self.text, "macos-seal")
        before, after = seal.split("Seal both thin slices", 1)
        sealed_step, tail = after.split("Transfer only the verified signed installers", 1)
        self.assertNotIn("secrets.APPLE_", before)
        self.assertIn("secrets.APPLE_CERTIFICATE", sealed_step)
        self.assertNotIn("secrets.APPLE_", tail)

    def test_artifact_resolution_uses_the_api_and_highest_attempt(self):
        seal = section(self.text, "macos-seal")
        self.assertIn("desktop-release-inputs.py select", seal)
        self.assertIn("--prefix desktop-native", seal)
        self.assertIn("GITHUB_TOKEN: ${{ github.token }}", seal)
        publish = section(self.text, "publish")
        self.assertIn("--prefix desktop-release-stage", publish)

    def test_both_macos_builders_and_the_sealer_use_the_intel_host(self):
        native = section(self.text, "native")
        self.assertEqual(native.count("os: macos-15-intel"), 2)
        self.assertNotIn("os: macos-15\n", native)
        self.assertIn("os: windows-2022", native)
        self.assertIn("os: windows-11-arm", native)
        arm = native.index("target: macos-aarch64")
        arm_row = native[:arm]
        self.assertIn("- os: macos-15-intel", arm_row)
        self.assertIn("runner_arch: X64", native[arm:arm + 400])
        self.assertIn("package_target_arch: arm64", native[arm:arm + 400])
        self.assertEqual(native.count("package_target_arch: arm64"), 1)
        seal = section(self.text, "macos-seal")
        self.assertIn("\n    runs-on: macos-15-intel\n", seal)
        self.assertIn('[ "$RUNNER_ARCH_VALUE" = "X64" ]', seal)
        publish = section(self.text, "publish")
        self.assertIn("\n    runs-on: macos-15-intel\n", publish)
        # The only genuine macos-15 host is the manual ARM64 window rehearsal,
        # which consumes the Intel cross build without rebuilding it.
        self.assertEqual(self.text.count("\n    runs-on: macos-15\n"), 1)
        smoke = section(self.text, "macos-arm-smoke")
        self.assertIn("\n    runs-on: macos-15\n", smoke)
        self.assertNotIn("package-macos.sh", smoke)
        self.assertNotIn("cargo build", smoke)
        # The artifact helper resolves these exact job names, including the ARM
        # target whose job now runs on the Intel cross host.
        self.assertIn("name: native (${{ matrix.target }})", native)
        self.assertIn("name: seal, verify, and rehearse (macos-signing)", seal)

    def test_only_the_arm_row_installs_and_passes_the_explicit_target(self):
        native = section(self.text, "native")
        add = native.split("Add the aarch64 target for the Intel ARM cross build", 1)[1]
        add = add.split("\n      - name:", 1)[0]
        self.assertIn("if: matrix.target == 'macos-aarch64'", add)
        self.assertIn("rustup target add aarch64-apple-darwin", add)
        self.assertNotIn("x86_64-apple-darwin", add)
        build = native.split("Build the guarded macOS package", 1)[1]
        build = build.split("\n      - name:", 1)[0]
        self.assertIn("PACKAGE_TARGET_ARCH: ${{ matrix.package_target_arch }}", build)
        self.assertIn("PACKAGE_SOURCE_ONLY: ${{ matrix.package_source_only }}", build)
        self.assertIn(
            'if [ "${PACKAGE_SOURCE_ONLY:-}" = "true" ] && [ -n "${PACKAGE_TARGET_ARCH:-}" ]; then',
            build,
        )
        self.assertIn(
            'bash scripts/release/package-macos.sh --source-only --target-arch "$PACKAGE_TARGET_ARCH"',
            build,
        )
        self.assertIn('elif [ "${PACKAGE_SOURCE_ONLY:-}" = "true" ]; then', build)
        self.assertIn("bash scripts/release/package-macos.sh --source-only", build)
        self.assertIn('elif [ -n "${PACKAGE_TARGET_ARCH:-}" ]; then', build)
        self.assertIn('bash scripts/release/package-macos.sh --target-arch "$PACKAGE_TARGET_ARCH"', build)
        self.assertIn(
            "else\n            bash scripts/release/package-macos.sh\n          fi", build)
        # Both macOS release/rehearsal rows request the app-only source package:
        # the ARM row also passes its explicit target so its companion DMG can
        # be created from the exact same verified app.
        self.assertEqual(native.count("package_source_only: true"), 2)
        arm_row = native[native.index("target: macos-aarch64"):native.index("target: macos-x86_64")]
        x64_row = native[native.index("target: macos-x86_64"):native.index("target: windows-x86_64")]
        self.assertIn("package_target_arch: arm64", arm_row)
        self.assertIn("package_source_only: true", arm_row)
        self.assertIn("package_source_only: true", x64_row)
        self.assertNotIn("package_target_arch", x64_row)
        # macOS still runs the shipped Bash 3.2, which cannot expand an empty
        # array under `set -u`; keep the argument handling explicit.
        self.assertNotIn("args=(", build)
        self.assertNotIn("${args[@]}", build)

    def test_macos_package_command_has_no_empty_array_expansion(self):
        native = section(self.text, "native")
        build = native.split("Build the guarded macOS package", 1)[1]
        build = build.split("\n      - name:", 1)[0]
        body = textwrap.dedent(build.split("        run: |\n", 1)[1])
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            stub = root / "scripts" / "release" / "package-macos.sh"
            stub.parent.mkdir(parents=True)
            stub.write_text(
                "#!/usr/bin/env bash\n"
                'if [ "$#" -eq 0 ]; then : > "$ARGV_OUT"; '
                'else printf \'%s\\n\' "$@" > "$ARGV_OUT"; fi\n',
                encoding="utf-8",
            )
            out = root / "argv.txt"

            def run(target_arch: str, source_only: str = "") -> list[str]:
                env = os.environ.copy()
                env["PACKAGE_TARGET_ARCH"] = target_arch
                env["PACKAGE_SOURCE_ONLY"] = source_only
                env["ARGV_OUT"] = str(out)
                completed = subprocess.run(
                    ["/bin/bash", "-c", body], cwd=root, env=env,
                    capture_output=True, text=True, check=False,
                )
                self.assertEqual(completed.returncode, 0, completed.stderr)
                return out.read_text(encoding="utf-8").splitlines() if out.exists() else []

            self.assertEqual(run(""), [])
            self.assertEqual(run("", "true"), ["--source-only"])
            self.assertEqual(run("arm64"), ["--target-arch", "arm64"])
            # The ARM row is the explicit Intel-to-ARM cross producer and now
            # asks for the app bundle only; its companion DMG is built later.
            self.assertEqual(
                run("arm64", "true"), ["--source-only", "--target-arch", "arm64"]
            )

    def test_manual_arm_smoke_is_nonblocking_and_never_formal(self):
        smoke = section(self.text, "macos-arm-smoke")
        self.assertIn("github.event_name == 'workflow_dispatch'", smoke)
        self.assertIn("needs.preflight.outputs.is_release == 'false'", smoke)
        self.assertIn("runs-on: macos-15", smoke)
        self.assertIn('[ "$RUNNER_ARCH_VALUE" = "ARM64" ]', smoke)
        self.assertIn('[ "$EVENT_NAME" = "workflow_dispatch" ]', smoke)
        self.assertIn("stage-arm-rehearsal", smoke)
        self.assertIn("scripts/release/smoke-installed-macos.sh", smoke)
        self.assertIn("--mode ordinary", smoke)
        self.assertIn("--screenshot", smoke)
        self.assertIn("--github-summary", smoke)
        self.assertNotIn("actions/upload-artifact", smoke)
        self.assertNotIn("package-macos.sh", smoke)
        self.assertNotIn("cargo build", smoke)
        self.assertNotIn("seal.py", smoke)
        self.assertNotIn("publish-desktop.py", smoke)
        self.assertNotIn("rehearse-release.py", smoke)
        self.assertNotIn("secrets.", smoke)
        self.assertIn("no user personal configs or credentials are provisioned", smoke)
        self.assertNotIn("no Keychain read", smoke)
        self.assertNotIn("no local preferences", smoke)
        # Neither the sealer nor the publisher depends on the smoke.
        for name in ("macos-seal", "publish"):
            needs = section(self.text, name).split("needs:", 1)[1].split("runs-on:", 1)[0]
            self.assertNotIn("macos-arm-smoke", needs)
        self.assertNotIn("      - macos-arm-smoke\n", self.text)

    def test_rehearsal_dmg_companion_is_manual_only_and_nonblocking(self):
        native = section(self.text, "native")
        self.assertIn("record-dmg", native)
        self.assertIn("--producer-arch x86_64", native)
        self.assertNotIn("--native", native)
        # The ARM producer now asks cargo-packager for Alloto.app only; the
        # companion DMG is created from that exact verified app with the
        # helper's hdiutil path, never an upstream create-dmg tool.
        stage = native.split("Stage the rehearsal-only unsigned ARM DMG companion", 1)[1]
        stage = stage.split("\n      - name:", 1)[0]
        self.assertIn("build-rehearsal-dmg", stage)
        self.assertIn('--app "$attempt/out/Alloto.app"', stage)
        self.assertIn('--dmg "$dmg"', stage)
        self.assertNotIn("/usr/bin/hdiutil", stage)
        self.assertNotIn("create-dmg", native)
        self.assertIn(
            "desktop-rehearsal-dmg-macos-aarch64-r${{ github.run_id }}-a${{ github.run_attempt }}",
            native,
        )
        # The mandatory source artifact upload happens first; every optional
        # companion stage/upload/logging step is nonblocking and time-bounded.
        source_upload_index = native.index("Upload the unsigned native attempt")
        self.assertEqual(native.count("continue-on-error: true"), 3)
        source_upload = native.split("Upload the unsigned native attempt", 1)[1]
        source_upload = source_upload.split("\n      - name:", 1)[0]
        self.assertNotIn("continue-on-error", source_upload)
        for marker in (
            "Stage the rehearsal-only unsigned ARM DMG companion",
            "Upload the rehearsal-only unsigned ARM DMG companion",
            "Record the companion nonblocking scope",
        ):
            self.assertLess(source_upload_index, native.index(marker))
            block = native.split(marker, 1)[1].split("\n      - name:", 1)[0]
            self.assertIn("continue-on-error: true", block)
            self.assertIn("timeout-minutes:", block)
        companion_upload = native.split("Upload the rehearsal-only unsigned ARM DMG companion", 1)[1]
        companion_upload = companion_upload.split("\n      - name:", 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", companion_upload)
        self.assertIn("matrix.target == 'macos-aarch64'", companion_upload)
        self.assertIn("if-no-files-found: error", companion_upload)
        self.assertIn("retention-days: 1", companion_upload)
        self.assertNotIn("alloto-native", companion_upload)
        seal = section(self.text, "macos-seal")
        self.assertNotIn("desktop-rehearsal-dmg", seal)
        self.assertNotIn("companion", seal)

    def test_companion_skips_work_without_time_for_all_caps_and_native_grace(self):
        native = section(self.text, "native")

        def step(name):
            return native.split(f"- name: {name}\n", 1)[1].split("\n      - name:", 1)[0]

        def body(block):
            return textwrap.dedent(block.split("        run: |\n", 1)[1])

        guard = step("Guard event, runner, and secret-free build")
        stage = step("Stage the rehearsal-only unsigned ARM DMG companion")
        upload = step("Upload the rehearsal-only unsigned ARM DMG companion")
        log = step("Record the companion nonblocking scope")
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            fixture = root / "scripts/release/desktop-release-inputs.py"
            fixture.parent.mkdir(parents=True)
            fixture.write_text(
                "import sys\nfrom pathlib import Path\n"
                "command = sys.argv[1]\n"
                "if command == 'find-attempt':\n"
                "    print('.')\n"
                "elif command == 'build-rehearsal-dmg':\n"
                "    Path(sys.argv[sys.argv.index('--dmg') + 1]).write_bytes(b'unsigned-arm-dmg')\n"
                "else:\n"
                "    Path(sys.argv[sys.argv.index('--out') + 1]).write_bytes(b'{}\\n')\n",
                encoding="utf-8",
            )
            # Freeze only clock reads; execute the workflow's actual Bash and
            # Python admission code. Preflight ended 10 minutes before the
            # first native step; that gap must not extend the budget.
            (root / "sitecustomize.py").write_text(
                "import os, time\n"
                "time.time = lambda: float(os.environ['FAKE_WALL'])\n"
                "time.clock_gettime = lambda _: float(os.environ['FAKE_MONOTONIC'])\n",
                encoding="utf-8",
            )

            def run(block, **values):
                output = root / "output"
                output.write_text("", encoding="utf-8")
                result = subprocess.run(
                    ["/bin/bash", "-c", body(block)], cwd=root,
                    env={"PATH": os.environ["PATH"], "PYTHONPATH": raw,
                         "GITHUB_OUTPUT": str(output), **values},
                    capture_output=True, text=True, timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                return dict(line.split("=", 1) for line in output.read_text().splitlines())

            for i, (event, target, anchor, clock, admitted) in enumerate((
                ("workflow_dispatch", "macos-aarch64", "1700000000", "15399", True),
                ("workflow_dispatch", "macos-aarch64", "1700000000", "15400", False),
                ("workflow_dispatch", "macos-aarch64", "1700000000", "16000", False),
                ("workflow_dispatch", "macos-aarch64", "", "10001", False),
                ("workflow_dispatch", "macos-aarch64", "invalid", "10001", False),
                ("workflow_dispatch", "macos-aarch64", "1700000601", "10001", False),
                ("workflow_dispatch", "macos-x86_64", "1700000000", "10001", False),
                ("push", "macos-aarch64", "1700000000", "10001", False),
            )):
                with self.subTest(event=event, target=target, anchor=anchor, clock=clock):
                    temp = root / f"runner-{i}"
                    temp.mkdir()
                    ref = "refs/heads/main" if event == "workflow_dispatch" else "refs/tags/v1.2.3"
                    context = dict(
                        EVENT_NAME=event, TARGET=target, REF=ref, SHA="example", PREFLIGHT_SHA="example",
                        WORKFLOW_REF=f"alloto-ai/alloto-desktop/.github/workflows/desktop-release.yml@{ref}",
                        REPOSITORY="alloto-ai/alloto-desktop", RUNNER_ENVIRONMENT="github-hosted",
                        RUNNER_OS_VALUE="macOS", EXPECTED_OS="macOS", RUNNER_ARCH_VALUE="X64",
                        EXPECTED_ARCH="X64", IS_RELEASE="true" if event == "push" else "false",
                        VERSION="1.2.3", RUN_ID="1", RUN_ATTEMPT="1",
                        RUNNER_TEMP=str(temp), GITHUB_WORKSPACE=raw,
                        ARM_PREFLIGHT_EPOCH=anchor,
                    )
                    timing = run(guard, **context, FAKE_WALL="1700000600", FAKE_MONOTONIC="10000")
                    # A wall-clock step back during build must not extend the lease.
                    outputs = run(stage, **context, FAKE_WALL="1700000000", FAKE_MONOTONIC=clock,
                                  ARM_COMPANION_CUTOFF=timing.get("arm_companion_cutoff", ""))
                    self.assertEqual((temp / "alloto-dmg-companion").exists(), admitted)
                    self.assertEqual(
                        (temp / "alloto-dmg-companion" / "Alloto_1.2.3_aarch64.dmg").exists(),
                        admitted,
                    )
                    self.assertEqual(outputs.get("admitted") == "true", admitted)

        self.assertIn("\n    timeout-minutes: 120\n", native)
        for block, cap in ((stage, 5), (upload, 5), (log, 2)):
            self.assertIn(f"timeout-minutes: {cap}\n", block)
        for block in (upload, log):
            self.assertIn("steps.companion.outputs.admitted == 'true'", block)
        self.assertIn("!cancelled()", log)
        self.assertIn("arm_preflight_epoch: ${{ steps.context.outputs.arm_preflight_epoch }}",
                      section(self.text, "preflight"))
        self.assertIn("ARM_PREFLIGHT_EPOCH: ${{ needs.preflight.outputs.arm_preflight_epoch }}", guard)
        self.assertIn("ARM_COMPANION_CUTOFF: ${{ steps.native_guard.outputs.arm_companion_cutoff }}", stage)

    def test_no_live_release_action_is_hidden_in_the_file(self):
        self.assertNotIn("gh release create", self.text)
        self.assertNotIn("git tag", self.text)
        self.assertNotIn("git push", self.text)
        self.assertNotIn("workflow_dispatch:", section(self.text, "publish"))

    def test_rehearsal_does_not_upload_signed_output(self):
        seal = section(self.text, "macos-seal")
        before_upload, upload = seal.split("Transfer only the verified signed installers", 1)
        cleanup = upload.split("Remove every temporary signed file", 1)[1]
        self.assertNotIn("actions/upload-artifact", before_upload)
        self.assertIn("rm -rf", cleanup)
        self.assertIn("always()", cleanup)

    def test_workflow_needs_no_actionlint_lint_exception(self):
        # The workflow now uses only standard concurrency keys, so no
        # repository-level actionlint ignore config may exist or be needed.
        self.assertFalse((REPO_ROOT / ".github" / "actionlint.yaml").exists())
        self.assertNotIn("unexpected key", self.text)

    def test_required_action_pins_match_repo_convention(self):
        # The repository masks the action owner names, so pin the exact SHAs.
        for pin in ("3d3c42e5aac5ba805825da76410c181273ba90b1",
                    "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
                    "6323deb102c322ba6fcbdcafc7e3dddab59af2b6",
                    "ea165f8d65b6e75b540449e92b4886f43607fa02"):
            self.assertIn(pin, self.text)
        # The ZIP-extracting download-artifact action is replaced by the helper,
        # which authenticates the exact artifact ID and digest before extraction.
        self.assertNotIn("d3f86a106a0bac45b974a628896c90dbdf5c8093", self.text)

    def test_artifact_downloads_are_authenticated_by_the_helper(self):
        seal = section(self.text, "macos-seal")
        publish = section(self.text, "publish")
        for body, prefix in ((seal, "desktop-native"), (publish, "desktop-release-stage")):
            self.assertIn("desktop-release-inputs.py select", body)
            self.assertIn(f"--prefix {prefix}", body)
            self.assertIn("GITHUB_TOKEN: ${{ github.token }}", body)
        self.assertNotIn("d3f86a106a0bac45b974a628896c90dbdf5c8093", self.text)

    def test_tag_ancestry_uses_fetched_history_and_manual_stays_current_main(self):
        preflight = section(self.text, "preflight")
        self.assertIn('git merge-base --is-ancestor "$PEELED" "$ORIGIN_MAIN"', preflight)
        self.assertNotIn('[ "$PEELED" = "$ORIGIN_MAIN" ]', preflight)
        self.assertIn('[ "$PEELED" = "$SHA" ]', preflight)
        self.assertIn('[ "$SHA" = "$ORIGIN_MAIN" ]', preflight)
        self.assertIn('refs/tags/${TAG}^{commit}', preflight)
        publish = section(self.text, "publish")
        self.assertIn('git merge-base --is-ancestor "$PEELED" "$ORIGIN_MAIN"', publish)
        self.assertIn('[ "$PEELED" = "$SHA" ]', publish)
        self.assertNotIn(
            "[ \"$(git rev-parse --verify 'refs/remotes/origin/main^{commit}')\" = \"$SHA\" ]",
            publish,
        )

    def test_update_signer_builds_its_own_workspace_in_an_owned_target_dir(self):
        publish = section(self.text, "publish")
        signer = publish.split("Build the existing update signer", 1)[1]
        signer = signer.split("Publish the four verified installers", 1)[0]
        self.assertIn("cargo build --locked", signer)
        self.assertIn("--manifest-path crates/alloto-updater/Cargo.toml", signer)
        self.assertIn("--bin alloto-update-sign", signer)
        self.assertIn('--target-dir "$signer_root/target"', signer)
        self.assertIn('mktemp -d "$RUNNER_TEMP/alloto-update-signer.XXXXXX"', signer)
        self.assertIn("= \"700\"", signer)
        self.assertNotIn("-p alloto-updater", publish)
        self.assertNotIn("--features", signer)

    def test_update_signing_key_is_private_0600_and_trap_cleaned(self):
        publish = section(self.text, "publish")
        step = publish.split("Publish the four verified installers", 1)[1]
        step = step.split("Record that publication ran", 1)[0]
        self.assertIn('mktemp -d "$RUNNER_TEMP/alloto-update-signing.XXXXXX"', step)
        self.assertIn('key_file="$key_root/key"', step)
        self.assertIn('stat -f \'%Lp\' "$key_root"', step)
        self.assertIn('= "700"', step)
        self.assertIn('stat -f \'%Lp\' "$key_file"', step)
        self.assertIn('= "600"', step)
        self.assertIn("trap cleanup_key EXIT", step)
        self.assertIn("unset UPDATE_SIGNING_KEY_MATERIAL", step)
        self.assertNotIn('echo "$UPDATE_SIGNING_KEY_MATERIAL"', step)
        self.assertNotIn('echo $UPDATE_SIGNING_KEY_MATERIAL', step)
        self.assertNotIn('printf \'%s\\n\' "$UPDATE_SIGNING_KEY_MATERIAL"\n', step)

    def test_windows_native_uses_7zip_to_prove_bundled_executable_arch(self):
        native = section(self.text, "native")
        self.assertIn("--seven-zip $sevenZip", native)
        self.assertIn("7z.exe", native)
        self.assertIn("bundled alloto-desktop.exe architecture", native)


if __name__ == "__main__":
    unittest.main()
