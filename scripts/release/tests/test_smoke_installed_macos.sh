#!/usr/bin/env bash
# Offline fixture tests for the manual installed-package smoke.
#
# Nothing is mounted, launched, built, installed, signed, or published. The
# digest/attempt/containment helpers run against temporary fixtures, and the
# script/workflow text is inspected for the safety properties this slice
# promises. The hosted-only entry point is not executed against a real package.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$here/../../.." && pwd)
script="$repo_root/scripts/release/smoke-installed-macos.sh"
workflow="$repo_root/.github/workflows/desktop-installed-smoke.yml"
ci_workflow="$repo_root/.github/workflows/ci.yml"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

[ -f "$script" ] || fail "missing $script"
[ -f "$workflow" ] || fail "missing $workflow"

# Source the script in library mode: main() must not run.
# shellcheck source=../smoke-installed-macos.sh
# shellcheck disable=SC1091
. "$script"

work=$(mktemp -d "${TMPDIR:-/tmp}/alloto-installed-smoke-test.XXXXXX")
cleanup() { rm -rf "$work"; }
trap cleanup EXIT INT TERM HUP

# 1. Exactly one fresh macOS attempt, no symlinks, no non-directories.
empty_repo="$work/empty-repo"
mkdir -p "$empty_repo"
if find_attempt "$empty_repo" >"$work/no-stage.txt" 2>&1; then
  fail "find_attempt accepted a missing staging root"
fi
grep -q 'no packaging staging root' "$work/no-stage.txt" || fail "missing staging-root diagnostic"

repo="$work/repo"
stage="$repo/target/packager"
mkdir -p "$stage"
if find_attempt "$repo" >"$work/none.txt" 2>&1; then
  fail "find_attempt accepted zero attempts"
fi
grep -q 'found 0' "$work/none.txt" || fail "missing zero-attempt diagnostic"

first="$stage/macos-first"
mkdir -p "$first"
if [ "$(find_attempt "$repo")" != "$first" ]; then
  fail "find_attempt did not return the single attempt"
fi

second="$stage/macos-second"
mkdir -p "$second"
if find_attempt "$repo" >"$work/two.txt" 2>&1; then
  fail "find_attempt accepted two attempts"
fi
grep -q 'found 2' "$work/two.txt" || fail "missing two-attempt diagnostic"
rm -rf "$second"

outside_attempt="$work/outside-attempt"
mkdir -p "$outside_attempt"
rm -rf "$first"
ln -s "$outside_attempt" "$first"
if find_attempt "$repo" >"$work/symlink-attempt.txt" 2>&1; then
  fail "find_attempt accepted a symlinked attempt"
fi
grep -q 'must not be a symlink' "$work/symlink-attempt.txt" || fail "missing symlinked-attempt diagnostic"
rm "$first"
mkdir -p "$first"

real_stage="$work/real-stage"
mkdir -p "$real_stage"
rm -rf "$stage"
ln -s "$real_stage" "$stage"
if find_attempt "$repo" >"$work/symlink-stage.txt" 2>&1; then
  fail "find_attempt accepted a symlinked staging root"
fi
grep -q 'must not be a symlink' "$work/symlink-stage.txt" || fail "missing symlinked-stage diagnostic"
rm "$stage"
mkdir -p "$stage" "$stage/macos-first"

# 2. Exactly one DMG in the fresh output directory.
out="$stage/macos-first/out"
mkdir -p "$out"
if find_dmg "$out" >"$work/no-dmg.txt" 2>&1; then
  fail "find_dmg accepted zero DMGs"
fi
grep -q 'found 0' "$work/no-dmg.txt" || fail "missing zero-DMG diagnostic"
printf 'dmg-bytes' >"$out/Alloto_0.1.0_aarch64.dmg"
if [ "$(find_dmg "$out")" != "$out/Alloto_0.1.0_aarch64.dmg" ]; then
  fail "find_dmg did not return the single DMG"
fi
printf 'second' >"$out/duplicate.dmg"
# duplicate.dmg does not match Alloto_*.dmg and must be ignored.
if [ "$(find_dmg "$out")" != "$out/Alloto_0.1.0_aarch64.dmg" ]; then
  fail "find_dmg matched an unrelated file"
fi
printf 'second' >"$out/Alloto_0.1.0_extra.dmg"
if find_dmg "$out" >"$work/two-dmg.txt" 2>&1; then
  fail "find_dmg accepted two DMGs"
fi
grep -q 'found 2' "$work/two-dmg.txt" || fail "missing two-DMG diagnostic"
rm "$out/Alloto_0.1.0_extra.dmg" "$out/duplicate.dmg"
mv "$out/Alloto_0.1.0_aarch64.dmg" "$work/real.dmg"
ln -s "$work/real.dmg" "$out/Alloto_0.1.0_aarch64.dmg"
if find_dmg "$out" >"$work/symlink-dmg.txt" 2>&1; then
  fail "find_dmg accepted a symlinked DMG"
fi
grep -q 'must not be a symlink' "$work/symlink-dmg.txt" || fail "missing symlinked-DMG diagnostic"
rm "$out/Alloto_0.1.0_aarch64.dmg"

# 3. Digest and size helpers, including symlink refusal.
printf 'abc' >"$work/abc"
expected=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
[ "$(digest_file "$work/abc")" = "$expected" ] || fail "digest_file produced the wrong SHA-256"
[ "$(file_size "$work/abc")" = "3" ] || fail "file_size produced the wrong size"
ln -s "$work/abc" "$work/abc-link"
if digest_file "$work/abc-link" >"$work/symlink-digest.txt" 2>&1; then
  fail "digest_file followed a symlink"
fi
grep -q 'must not be a symlink' "$work/symlink-digest.txt" || fail "missing symlinked-digest diagnostic"

# 4. Installed paths must stay inside the explicit run root.
root="$work/run-root"
mkdir -p "$root/Applications/Alloto.app/Contents/MacOS" "$work/outside"
printf 'bin' >"$root/Applications/Alloto.app/Contents/MacOS/alloto-desktop"
printf 'bin' >"$work/outside/alloto-desktop"
canonical_root=$(cd "$root" && pwd -P)
inside=$(require_within "$root" "$root/Applications/Alloto.app/Contents/MacOS/alloto-desktop" "installed executable")
case "$inside" in
  "$canonical_root"/*) ;;
  *) fail "require_within did not return the canonical inside path: $inside" ;;
esac
if require_within "$root" "$work/outside/alloto-desktop" "installed executable" >"$work/outside.txt" 2>&1; then
  fail "require_within accepted a path outside the isolated root"
fi
grep -q 'outside the isolated root' "$work/outside.txt" || fail "missing containment diagnostic"

# 5. Hosted-only refusal before any mount/launch.
if (unset GITHUB_ACTIONS; require_hosted) >"$work/not-ci.txt" 2>&1; then
  fail "require_hosted accepted a non-Actions host"
fi
grep -q 'outside GitHub Actions' "$work/not-ci.txt" || fail "missing non-Actions diagnostic"
if (GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=self-hosted RUNNER_OS=macOS require_hosted) \
  >"$work/self-hosted.txt" 2>&1; then
  fail "require_hosted accepted a self-hosted runner"
fi
grep -q 'non GitHub-hosted' "$work/self-hosted.txt" || fail "missing self-hosted diagnostic"
if (GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=Linux require_hosted) \
  >"$work/linux.txt" 2>&1; then
  fail "require_hosted accepted a non-macOS runner"
fi
grep -q 'macOS-only' "$work/linux.txt" || fail "missing non-macOS diagnostic"
if [ "$(uname -s)" = "Darwin" ] && [ "$(uname -m)" = "arm64" ]; then
  (GITHUB_ACTIONS=true RUNNER_ENVIRONMENT=github-hosted RUNNER_OS=macOS require_hosted) ||
    fail "require_hosted rejected a GitHub-hosted arm64 macOS runner"
fi

# 6. Argument handling never reaches the mount path.
if (unset GITHUB_ACTIONS; bash "$script" --validator /bin/echo) >"$work/no-shot.txt" 2>&1; then
  fail "the script accepted a missing --screenshot"
fi
grep -q -- '--screenshot is required' "$work/no-shot.txt" || fail "missing screenshot argument diagnostic"
if (unset GITHUB_ACTIONS; bash "$script" --nonsense) >"$work/bad-arg.txt" 2>&1; then
  fail "the script accepted an unknown argument"
fi
grep -q 'unknown argument' "$work/bad-arg.txt" || fail "missing unknown-argument diagnostic"

# 7. End-to-end fixture run with fake mount/copy/capture tools. No DMG, app,
# installer, or network is real; the fixture app only writes the D0 marker.
fake_repo="$work/fake-repo"
fake_scripts="$fake_repo/scripts/release"
mkdir -p "$fake_scripts" "$fake_repo/target/packager/macos-fixture/out/Alloto.app/Contents/MacOS" \
  "$fake_repo/scripts" "$work/fake-bin" "$work/temp"
cp "$script" "$fake_scripts/smoke-installed-macos.sh"
fake_app="$fake_repo/target/packager/macos-fixture/out/Alloto.app/Contents/MacOS/alloto-desktop"
cat >"$fake_app" <<'FAKE_APP'
#!/usr/bin/env bash
set -euo pipefail
marker=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --probe-ready-file) marker=$2; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$marker" ] || exit 3
printf '%s\n' "$0" >>"${FAKE_LAUNCH_LOG:?}"
printf 'alloto-desktop probe marker\nframe_callback=observed\ncapture=only\nvisual_check=required\nos=macos\narch=aarch64\n' >"$marker"
exec sleep 60
FAKE_APP
chmod +x "$fake_app"
printf 'fixture-dmg' >"$fake_repo/target/packager/macos-fixture/out/Alloto_0.1.0_aarch64.dmg"
cat >"$fake_repo/scripts/check-macos-minimum.sh" <<'FAKE_MINIMUM'
#!/usr/bin/env bash
[ -f "$1" ] || exit 1
echo "PASS: fixture minimum"
FAKE_MINIMUM
cat >"$work/fake-bin/hdiutil" <<'FAKE_HDIUTIL'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  attach)
    shift
    mount=""
    while [ "$#" -gt 0 ]; do
      case "$1" in
        -mountpoint) mount=$2; shift 2 ;;
        *) shift ;;
      esac
    done
    [ -n "$mount" ] || exit 1
    mkdir -p "$mount/Alloto.app/Contents/MacOS"
    cp "$FAKE_DMG_APP" "$mount/Alloto.app/Contents/MacOS/alloto-desktop"
    chmod +x "$mount/Alloto.app/Contents/MacOS/alloto-desktop"
    ;;
  detach)
    rm -rf "${2:?}"
    ;;
  *) exit 1 ;;
esac
FAKE_HDIUTIL
cat >"$work/fake-bin/ditto" <<'FAKE_DITTO'
#!/usr/bin/env bash
set -euo pipefail
rm -rf "$2"
cp -R "$1" "$2"
FAKE_DITTO
cat >"$work/fake-bin/screencapture" <<'FAKE_SCREENCAPTURE'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = "-x" ] || exit 1
printf 'fake-png' >"$2"
FAKE_SCREENCAPTURE
cat >"$work/fake-bin/xcrun" <<'FAKE_XCRUN'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = "lipo" ] && [ "${2:-}" = "-archs" ] || exit 1
printf 'arm64\n'
FAKE_XCRUN
cat >"$work/fake-validator" <<'FAKE_VALIDATOR'
#!/usr/bin/env bash
set -euo pipefail
[ -f "$1" ] || exit 1
echo "PASS: fixture probe window and marker row are visible"
FAKE_VALIDATOR
chmod +x "$work"/fake-bin/* "$work/fake-validator"

env \
  GITHUB_ACTIONS=true \
  RUNNER_ENVIRONMENT=github-hosted \
  RUNNER_OS=macOS \
  RUNNER_TEMP="$work/temp" \
  PATH="$work/fake-bin:$PATH" \
  SHASUM=/usr/bin/shasum \
  HDIUTIL="$work/fake-bin/hdiutil" \
  DITTO="$work/fake-bin/ditto" \
  SCREENCAPTURE="$work/fake-bin/screencapture" \
  XCRUN="$work/fake-bin/xcrun" \
  FAKE_DMG_APP="$fake_app" \
  FAKE_LAUNCH_LOG="$work/launch.log" \
  bash "$fake_scripts/smoke-installed-macos.sh" \
  --validator "$work/fake-validator" \
  --screenshot "$work/shot.png" \
  --github-summary "$work/summary.md" >"$work/smoke-run.log" 2>&1 ||
  { cat "$work/smoke-run.log" >&2; fail "fixture installed smoke did not complete"; }

grep -q 'ok    launched only the installed copy' "$work/smoke-run.log" ||
  fail "fixture installed smoke did not report success"
grep -q 'frame_callback=observed' "$work/summary.md" || fail "summary did not record the probe marker"
grep -q 'process alive at marker and screenshot' "$work/summary.md" ||
  fail "summary did not record the live probe process"
grep -q 'Windows installation/launch remains unproven' "$work/summary.md" ||
  fail "summary did not record the Windows capability limit"
grep -q 'no updater staging' "$work/summary.md" || fail "summary did not record the updater non-claim"
app_digest=$(digest_file "$fake_app")
[ "$(grep -c "$app_digest" "$work/summary.md")" -eq 3 ] ||
  fail "summary did not bind the packaged, mounted, and installed executable digests"
dmg_digest=$(digest_file "$fake_repo/target/packager/macos-fixture/out/Alloto_0.1.0_aarch64.dmg")
grep -q "$dmg_digest" "$work/summary.md" || fail "summary did not record the DMG digest"
grep -q 'Applications/Alloto.app/Contents/MacOS/alloto-desktop' "$work/launch.log" ||
  fail "the installed copy was not the launched path"
if grep -q 'target/packager.*/build\|target/debug/alloto-desktop' "$work/launch.log"; then
  fail "the fixture run launched a build-tree binary"
fi
ls "$work"/temp/alloto-installed-smoke-*/Applications/Alloto.app >/dev/null 2>&1 ||
  fail "the isolated installed app root was not retained"

# 8. Static workflow contract: manual, read-only, macOS-only, no publication.
grep -qE '^on:$' "$workflow" || fail "workflow has no trigger block"
grep -qE '^  workflow_dispatch:$' "$workflow" || fail "workflow is not workflow_dispatch"
if grep -qE '^  (pull_request|pull_request_target|push|schedule):' "$workflow"; then
  fail "workflow has a non-manual trigger"
fi
grep -q 'runs-on: macos-15' "$workflow" || fail "workflow is missing the macos-15 runner"
if grep -qE 'runs-on:.*windows' "$workflow"; then
  fail "workflow runs a Windows job without an isolated installer harness"
fi
grep -q 'contents: read' "$workflow" || fail "workflow is not contents: read"
if grep -qE '^[[:space:]]*secrets:[[:space:]]*$|\$\{\{[[:space:]]*secrets\.' "$workflow"; then
  fail "workflow references secrets"
fi
if grep -qE '^[[:space:]]*environment:[[:space:]]*$' "$workflow"; then
  fail "workflow uses a GitHub environment"
fi
grep -q 'bash scripts/release/package-macos.sh' "$workflow" || fail "workflow does not reuse the guarded package script"
grep -q -- '--verify-payload macos-arm64' "$workflow" || fail "workflow does not verify the updater payload"
grep -q 'scripts/release/smoke-installed-macos.sh' "$workflow" || fail "workflow does not run the installed smoke"
grep -q -- '--bin check-probe-screenshot' "$workflow" || fail "workflow does not build the D0 validator"
grep -q 'alloto-installed-smoke-screenshot-macos-15' "$workflow" || fail "workflow does not name the screenshot artifact"
grep -q 'not attempted' "$workflow" || fail "workflow does not record the Windows capability limit"
for forbidden in 'gh release' 'aws s3' 'r2.cloudflarestorage' 'Add-MpPreference' 'package-windows.ps1'; do
  if grep -qF "$forbidden" "$workflow"; then
    fail "workflow contains forbidden publication or Windows-installer step: $forbidden"
  fi
done
if grep -q 'desktop-installed-smoke' "$ci_workflow"; then
  fail "the required ci workflow references the manual installed smoke"
fi

# 9. Static script contract: installed copy only, isolated roots, no activation.
grep -q 'attach -readonly -nobrowse' "$script" || fail "script does not mount the DMG read-only"
grep -q 'CFFIXED_USER_HOME' "$script" || fail "script does not isolate CoreFoundation preferences"
grep -q 'check-macos-minimum.sh' "$script" || fail "script does not reuse the D0 minimum check"
grep -q 'installed_path' "$script" || fail "script does not launch the installed path"
grep -q 'frame_callback=observed' "$script" || fail "script does not assert the probe marker"
if grep -q 'target/debug/alloto-desktop\|target/release/alloto-desktop' "$script"; then
  fail "script refers to a build-tree app binary"
fi
for forbidden in 'launchctl' 'networksetup' 'cargo-packager' 'cargo build' 'curl' 'wget'; do
  if grep -qF "$forbidden" "$script"; then
    fail "script contains an out-of-scope operation: $forbidden"
  fi
done
if grep -qE 'open -a|/usr/bin/open' "$script"; then
  fail "script uses the LaunchServices opener"
fi

echo "PASS: installed smoke fixtures, containment, hosted refusal, and static contracts are inert and fail closed"