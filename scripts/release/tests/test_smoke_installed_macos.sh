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
if (unset GITHUB_ACTIONS; bash "$script" --mode test-endpoint --screenshot "$work/disabled.png") \
  >"$work/endpoint-mode.txt" 2>&1; then
  fail "the script accepted test-endpoint without a port"
fi
grep -q -- '--test-endpoint-port must be a bare decimal port' "$work/endpoint-mode.txt" ||
  fail "the test-endpoint mode did not require a bare decimal port"
if (unset GITHUB_ACTIONS; bash "$script" --mode test-endpoint --test-endpoint-port x1 \
  --screenshot "$work/disabled.png") >"$work/endpoint-bad-port.txt" 2>&1; then
  fail "the script accepted a non-decimal test-endpoint port"
fi
grep -q -- '--test-endpoint-port must be a bare decimal port' "$work/endpoint-bad-port.txt" ||
  fail "the malformed test-endpoint port did not stop at argument parsing"
if (unset GITHUB_ACTIONS; bash "$script" --mode unknown --screenshot "$work/disabled.png") \
  >"$work/unknown-mode.txt" 2>&1; then
  fail "the script accepted an unknown mode"
fi
grep -q -- '--mode must be probe, ordinary, test-endpoint, window-setup, or local-window-setup' "$work/unknown-mode.txt" ||
  fail "the unknown mode did not stop at argument parsing"
# The release rehearsal reuses this exact ordinary entry point; valid arguments
# must get past parsing and stop only at the hosted guard.
if (unset GITHUB_ACTIONS; RUNNER_TEMP="$work" bash "$script" --mode ordinary \
  --screenshot "$work/ordinary.png" --github-summary "$work/ordinary.md") \
  >"$work/ordinary-mode.txt" 2>&1; then
  fail "ordinary mode ran outside GitHub Actions"
fi
grep -q 'refusing to mount or launch a package outside GitHub Actions' "$work/ordinary-mode.txt" ||
  fail "ordinary mode did not accept the regular --mode ordinary --screenshot CLI"

# The manual lane is local-only: it refuses hosted markers, takes no screenshot
# or CI summary, and its fixed port must match the checked Rust constant. These
# checks stop before cargo or any launch.
if (GITHUB_ACTIONS=true bash "$script" --mode local-window-setup \
  --manual-binary /bin/true) >"$work/local-hosted.txt" 2>&1; then
  fail "the manual lane accepted GitHub-hosted markers"
fi
grep -q 'refuses GitHub-hosted markers' "$work/local-hosted.txt" ||
  fail "missing hosted-marker refusal for the manual lane"
if (unset GITHUB_ACTIONS; bash "$script" --mode local-window-setup) \
  >"$work/local-binary.txt" 2>&1; then
  fail "the manual lane accepted a missing --manual-binary"
fi
grep -q -- '--manual-binary is required' "$work/local-binary.txt" ||
  fail "missing --manual-binary requirement for the manual lane"
if (unset GITHUB_ACTIONS; bash "$script" --mode local-window-setup \
  --manual-binary /bin/true --screenshot "$work/local.png") >"$work/local-shot.txt" 2>&1; then
  fail "the manual lane accepted a screenshot"
fi
grep -q -- '--screenshot is not used' "$work/local-shot.txt" ||
  fail "missing screenshot refusal for the manual lane"
manual_source=$(sed -n 's/^pub const MANUAL_WINDOW_PORT: u16 = \([0-9][0-9]*\);$/\1/p' \
  "$repo_root/crates/alloto-desktop/src/ui/ordinary.rs")
[ "$manual_source" = "$LOCAL_WINDOW_PORT" ] ||
  fail "the manual lane port $LOCAL_WINDOW_PORT does not match the checked MANUAL_WINDOW_PORT '$manual_source'"
grep -q -- '--manual-synthetic-home' "$repo_root/crates/alloto-desktop/src/ui/ordinary.rs" ||
  fail "the manual opt-in is missing from the checked source"

# 6b. The manual lane's pre-launch shape. A fixture binary stops immediately, so
# no UI, real home, Keychain, or preference store is involved; the checks cover
# the seeded 0600 files, the fixed loopback port, and the clean launch env.
local_repo="$work/local-repo"
mkdir -p "$local_repo/scripts/release" "$local_repo/scripts/client-verification" \
  "$local_repo/crates/alloto-desktop/src/ui" "$local_repo/target/debug" "$work/local-temp" \
  "$work/local-bin"
cat >"$work/local-bin/strings" <<'FAKE_LOCAL_STRINGS'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 1
cat "$1"
FAKE_LOCAL_STRINGS
chmod +x "$work/local-bin/strings"
cp "$script" "$local_repo/scripts/release/smoke-installed-macos.sh"
cp "$repo_root/scripts/client-verification/loopback_server.py" "$local_repo/scripts/client-verification/"
printf '%s\n' 'pub const MANUAL_WINDOW_PORT: u16 = 47654;' \
  >"$local_repo/crates/alloto-desktop/src/ui/ordinary.rs"
cat >"$local_repo/target/debug/alloto-desktop" <<'FAKE_MANUAL_APP'
#!/bin/bash
# fixture markers for the binary-string check: --manual-synthetic-home ALLOTO_TEST_ENDPOINT_PORT
printf '%s\n' "$@" >"$HOME/launch-argv.txt"
/usr/bin/env | /usr/bin/sort >"$HOME/launch-env.txt"
exit 3
FAKE_MANUAL_APP
chmod +x "$local_repo/target/debug/alloto-desktop"
local_temp=$(cd "$work/local-temp" && pwd -P)
if (
  unset GITHUB_ACTIONS
  TMPDIR="$local_temp" STRINGS="$work/local-bin/strings" \
    bash "$local_repo/scripts/release/smoke-installed-macos.sh" \
    --mode local-window-setup --manual-binary "$local_repo/target/debug/alloto-desktop"
) >"$work/manual-lane.txt" 2>&1; then
  fail "the manual lane accepted a fixture app that exited at startup"
fi
grep -q 'exited at startup' "$work/manual-lane.txt" ||
  fail "missing manual-lane startup diagnostic"
manual_root=""
for candidate in "$local_temp"/alloto-installed-smoke-*; do
  [ -d "$candidate" ] || continue
  [ -z "$manual_root" ] || fail "the manual lane left more than one synthetic root"
  manual_root=$candidate
done
[ -n "$manual_root" ] || fail "the manual lane left no synthetic root"
lane_key=alloto-public-manual-window-fixture-not-a-credential
[ "$(read_fixture_field "$manual_root/loopback-fixture.json" api_key)" = "$lane_key" ] ||
  fail "the fixture did not publish the pinned key for the manual lane"
grep -qF 'Public fixture key (copy it before clicking Paste):' "$work/manual-lane.txt" ||
  fail "the manual lane did not print the public fixture key instruction"
grep -qF "$lane_key" "$work/manual-lane.txt" ||
  fail "the manual lane did not print the public fixture key"
[ "$(wc -l <"$manual_root/home/launch-argv.txt" | tr -d ' ')" = "2" ] ||
  fail "the manual lane passed more than the opt-in and the root to the app"
if grep -qF "$lane_key" "$manual_root/home/launch-argv.txt"; then
  fail "the manual lane passed the fixture key in argv"
fi
if grep -qF "$lane_key" "$manual_root/home/launch-env.txt"; then
  fail "the manual lane passed the fixture key in the app environment"
fi
grep -qx -- '--manual-synthetic-home' "$manual_root/home/launch-argv.txt" ||
  fail "the manual lane did not pass the manual opt-in"
[ "$(sed -n '2p' "$manual_root/home/launch-argv.txt")" = "$manual_root" ] ||
  fail "the manual lane did not pass the exact synthetic root"
grep -qx "HOME=$manual_root/home" "$manual_root/home/launch-env.txt" ||
  fail "the manual lane did not confine HOME to the synthetic root"
grep -qx "CFFIXED_USER_HOME=$manual_root/home" "$manual_root/home/launch-env.txt" ||
  fail "the manual lane did not confine CFFIXED_USER_HOME"
grep -qx "RUNNER_TEMP=$local_temp" "$manual_root/home/launch-env.txt" ||
  fail "the manual lane did not pin RUNNER_TEMP to the canonical parent"
grep -qx "PATH=$manual_root/home/stub-bin" "$manual_root/home/launch-env.txt" ||
  fail "the manual lane did not restrict PATH to the discovery stubs"
if grep -qE '^(ALLOTO_TEST_ENDPOINT_PORT|CLAUDE_CONFIG_DIR|CODEX_HOME|GITHUB_ACTIONS|RUNNER_ARCH)=' \
  "$manual_root/home/launch-env.txt"; then
  fail "the manual lane passed a hosted marker or client override to the app"
fi
[ "$(stat -f '%Lp' "$manual_root/home/.claude/settings.json")" = "600" ] ||
  fail "the seeded Claude settings are not private"
[ "$(stat -f '%Lp' "$manual_root/home/.codex/config.toml")" = "600" ] ||
  fail "the seeded Codex TOML is not private"
[ "$(stat -f '%Lp' "$manual_root/home/.codex/auth.json")" = "600" ] ||
  fail "the seeded Codex auth is not private"
grep -q 'model = "gpt-5"' "$manual_root/home/.codex/config.toml" ||
  fail "the seeded Codex TOML lost its unrelated model"
grep -q '^\[model_providers.keep\]$' "$manual_root/home/.codex/config.toml" ||
  fail "the seeded Codex TOML lost its unrelated provider table"
[ -x "$manual_root/home/stub-bin/claude" ] && [ -x "$manual_root/home/stub-bin/codex" ] ||
  fail "the manual lane did not seed both discovery stubs"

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
    ln -s /Applications "$mount/Applications"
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
case "${2:-}" in
  -l*) window=${2#-l} ;;
  *) exit 1 ;;
esac
[ -n "$window" ] && [ -n "${3:-}" ] || exit 1
printf '%s\n' "$2" >>"${FAKE_CAPTURE_LOG:?}"
printf 'fake-png' >"$3"
FAKE_SCREENCAPTURE
cat >"$work/fake-bin/xcrun" <<'FAKE_XCRUN'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = "lipo" ] && [ "${2:-}" = "-archs" ] || exit 1
printf 'arm64\n'
FAKE_XCRUN
# Deterministic replacement for `strings`: the fixture apps are text files, so
# a plain read makes the marker check exact and platform-independent.
cat >"$work/fake-bin/strings" <<'FAKE_STRINGS'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 1
cat "$1"
FAKE_STRINGS
cat >"$work/fake-window-lookup" <<'FAKE_LOOKUP'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 %s 760 420\n' "$1"
FAKE_LOOKUP
cat >"$work/wrong-owner-lookup" <<'FAKE_WRONG_OWNER'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 999 760 420\n'
FAKE_WRONG_OWNER
cat >"$work/failing-window-lookup" <<'FAKE_LOOKUP_FAILS'
#!/usr/bin/env bash
echo "no on-screen layer-0 window owned by pid $1" >&2
exit 3
FAKE_LOOKUP_FAILS
cat >"$work/fake-validator" <<'FAKE_VALIDATOR'
#!/usr/bin/env bash
set -euo pipefail
[ -f "$1" ] || exit 1
echo "PASS: fixture probe window and marker row are visible"
FAKE_VALIDATOR
chmod +x "$work"/fake-bin/* "$work/fake-window-lookup" "$work/wrong-owner-lookup" \
  "$work/failing-window-lookup" "$work/fake-validator"

run_fixture_smoke() {
  local lookup=$1 tag=$2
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
    STRINGS="$work/fake-bin/strings" \
    WINDOW_LOOKUP="$lookup" \
    FAKE_DMG_APP="$fake_app" \
    FAKE_LAUNCH_LOG="$work/launch.log" \
    FAKE_CAPTURE_LOG="$work/capture-$tag.log" \
    bash "$fake_scripts/smoke-installed-macos.sh" \
    --validator "$work/fake-validator" \
    --screenshot "$work/shot-$tag.png" \
    --github-summary "$work/summary-$tag.md"
}

if ! run_fixture_smoke "$work/fake-window-lookup" ok >"$work/smoke-run.log" 2>&1; then
  cat "$work/smoke-run.log" >&2
  fail "fixture installed smoke did not complete"
fi

grep -q 'ok    launched only the installed copy' "$work/smoke-run.log" ||
  fail "fixture installed smoke did not report success"
grep -q 'Proven window: 4242 [0-9][0-9]* 760 420' "$work/smoke-run.log" ||
  fail "fixture did not prove the PID-owned window before capture"
grep -q '^-l4242$' "$work/capture-ok.log" ||
  fail "fixture did not capture the proven window id only"
grep -q 'frame_callback=observed' "$work/summary-ok.md" || fail "summary did not record the probe marker"
grep -q 'process alive at marker and screenshot' "$work/summary-ok.md" ||
  fail "summary did not record the live probe process"
# shellcheck disable=SC2016 # literal markdown backticks
grep -q 'captured window: `4242 [0-9][0-9]* 760 420`' "$work/summary-ok.md" ||
  fail "summary did not record the owned window identity"
grep -q 'no full-desktop capture' "$work/summary-ok.md" ||
  fail "summary did not record the window-only capture scope"
grep -q 'Windows installation/launch remains unproven' "$work/summary-ok.md" ||
  fail "summary did not record the Windows capability limit"
grep -q 'no updater staging' "$work/summary-ok.md" || fail "summary did not record the updater non-claim"
app_digest=$(digest_file "$fake_app")
[ "$(grep -c "$app_digest" "$work/summary-ok.md")" -eq 3 ] ||
  fail "summary did not bind the packaged, mounted, and installed executable digests"
dmg_digest=$(digest_file "$fake_repo/target/packager/macos-fixture/out/Alloto_0.1.0_aarch64.dmg")
grep -q "$dmg_digest" "$work/summary-ok.md" || fail "summary did not record the DMG digest"
grep -q 'Applications/Alloto.app/Contents/MacOS/alloto-desktop' "$work/launch.log" ||
  fail "the installed copy was not the launched path"
if grep -q 'target/packager.*/build\|target/debug/alloto-desktop' "$work/launch.log"; then
  fail "the fixture run launched a build-tree binary"
fi
ls "$work"/temp/alloto-installed-smoke-*/Applications/Alloto.app >/dev/null 2>&1 ||
  fail "the isolated installed app root was not retained"

# 8. A lookup that reports another owner, or cannot find a window, fails closed
# before screencapture and never produces or uploads an image.
if run_fixture_smoke "$work/wrong-owner-lookup" wrong-owner >"$work/wrong-owner.log" 2>&1; then
  fail "the smoke accepted a window owned by a different pid"
fi
grep -q 'belongs to pid 999, not the tracked pid' "$work/wrong-owner.log" ||
  fail "missing wrong-owner diagnostic"
[ ! -e "$work/capture-wrong-owner.log" ] || fail "captured after a wrong-owner result"
[ ! -e "$work/shot-wrong-owner.png" ] || fail "produced an image after a wrong-owner result"

if run_fixture_smoke "$work/failing-window-lookup" lookup-fails >"$work/lookup-fails.log" 2>&1; then
  fail "the smoke accepted a failed window lookup"
fi
grep -q 'could not prove the installed app owns exactly one on-screen window' "$work/lookup-fails.log" ||
  fail "missing window-lookup failure diagnostic"
[ ! -e "$work/capture-lookup-fails.log" ] || fail "captured after a failed window lookup"
[ ! -e "$work/shot-lookup-fails.png" ] || fail "produced an image after a failed window lookup"

# 9. Foreground/main-window parsing. No app, window, or capture is real.
cat >"$work/fake-foreground" <<'FAKE_FOREGROUND'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 %s 760 420 foreground=true\n' "$1"
FAKE_FOREGROUND
cat >"$work/wrong-owner-foreground" <<'FAKE_WRONG_FOREGROUND'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 999 760 420 foreground=true\n'
FAKE_WRONG_FOREGROUND
cat >"$work/not-frontmost-foreground" <<'FAKE_NOT_FRONTMOST'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 %s 760 420 foreground=false\n' "$1"
FAKE_NOT_FRONTMOST
cat >"$work/short-foreground" <<'FAKE_SHORT'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '4242 %s 760 420\n' "$1"
FAKE_SHORT
chmod +x "$work/fake-foreground" "$work/wrong-owner-foreground" \
  "$work/not-frontmost-foreground" "$work/short-foreground"

foreground_repo="$work/foreground-repo"
mkdir -p "$foreground_repo"
[ "$(FOREGROUND_LOOKUP="$work/fake-foreground" prove_foreground_window "$foreground_repo" 4242)" = \
  "4242 4242 760 420 foreground=true" ] || fail "foreground proof did not accept a valid line"
for bad in wrong-owner-foreground not-frontmost-foreground short-foreground; do
  if FOREGROUND_LOOKUP="$work/$bad" prove_foreground_window "$foreground_repo" 4242 \
    >"$work/foreground-$bad.log" 2>&1; then
    fail "foreground proof accepted $bad"
  fi
done
grep -q 'not the frontmost' "$work/foreground-not-frontmost-foreground.log" ||
  fail "missing not-frontmost diagnostic"
grep -q "did not prove the installed PID's window" "$work/foreground-wrong-owner-foreground.log" ||
  fail "missing wrong-owner foreground diagnostic"

# The capture binding must reject a changed install even for the same live PID/window.
bound_digest=$(digest_file "$inside")
bound_window="4242 $$ 760 420 foreground=true"
FOREGROUND_LOOKUP="$work/fake-foreground" check_ordinary_capture_binding \
  "$foreground_repo" "$$" "$inside" "$bound_digest" "$bound_window" || fail "valid capture binding failed"
printf 'changed' >"$inside"
if FOREGROUND_LOOKUP="$work/fake-foreground" check_ordinary_capture_binding \
  "$foreground_repo" "$$" "$inside" "$bound_digest" "$bound_window"; then
  fail "capture binding accepted a changed installed digest"
fi

# 10. Static workflow contract: manual, read-only, macOS-only, no publication.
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

# 11. Static script contract: installed copy only, isolated roots, owned-window
# capture, no activation.
grep -q 'attach -readonly -nobrowse' "$script" || fail "script does not mount the DMG read-only"
grep -q 'CFFIXED_USER_HOME' "$script" || fail "script does not isolate CoreFoundation preferences"
grep -q 'check-macos-minimum.sh' "$script" || fail "script does not reuse the D0 minimum check"
grep -q 'installed_path' "$script" || fail "script does not launch the installed path"
grep -q 'frame_callback=observed' "$script" || fail "script does not assert the probe marker"
grep -q 'prove_window' "$script" || fail "script does not prove the window owner"
grep -q 'WINDOW_LOOKUP' "$script" || fail "script does not expose the window lookup seam"
# shellcheck disable=SC2016 # assert literal script text, not test-time expansion
grep -qF '"-l$window_id"' "$script" || fail "script does not capture the proven window id"
# shellcheck disable=SC2016
if grep -qF '"$SCREENCAPTURE" -x "$screenshot_path"' "$script"; then
  fail "script still performs a full-desktop capture"
fi
window_helper="$repo_root/scripts/release/macos-window-id.swift"
[ -f "$window_helper" ] || fail "missing the macOS window lookup helper"
grep -q 'kCGWindowOwnerPID' "$window_helper" || fail "window helper does not bind the owner PID"
grep -q 'optionOnScreenOnly' "$window_helper" || fail "window helper does not require on-screen windows"
grep -q 'layer == 0' "$window_helper" || fail "window helper does not require a normal window layer"
if [ "$(uname -s)" = "Darwin" ] && command -v xcrun >/dev/null 2>&1; then
  xcrun swiftc -typecheck "$window_helper" || fail "window helper does not type-check"
fi
foreground_helper="$repo_root/scripts/release/macos-window-foreground.swift"
[ -f "$foreground_helper" ] || fail "missing the foreground/main-window helper"
grep -q 'frontmostApplication' "$foreground_helper" || fail "foreground helper does not prove the frontmost application"
grep -q 'isActive' "$foreground_helper" || fail "foreground helper does not prove the active application"
grep -q 'optionOnScreenOnly' "$foreground_helper" || fail "foreground helper does not require on-screen windows"
grep -q 'layer == 0' "$foreground_helper" || fail "foreground helper does not require a normal window layer"
grep -q 'foreground=true' "$foreground_helper" || fail "foreground helper does not print the proof token"
if grep -q 'AXUIElement\|CGEvent' "$foreground_helper"; then
  fail "foreground helper uses accessibility or global event injection"
fi
if [ "$(uname -s)" = "Darwin" ] && command -v xcrun >/dev/null 2>&1; then
  xcrun swiftc -typecheck "$foreground_helper" || fail "foreground helper does not type-check"
fi
grep -q 'prove_foreground_window' "$script" || fail "script does not prove the foreground main window"
grep -q 'prove_sandbox_denies_all_loopback' "$script" || fail "script does not prove the regular-deny sandbox control"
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

# 12. The launch is allowed only for the correctly named DMG variant and only
# when the exact installed executable carries the marker the mode expects.
# Fake sandbox/python/sips keep the launch inert: no network, no real window.
endpoint_dmg="Alloto_0.1.0_aarch64-test-endpoint.dmg"
regular_dmg="Alloto_0.1.0_aarch64.dmg"
cat >"$work/fake-bin/sandbox-exec" <<'FAKE_SANDBOX'
#!/usr/bin/env bash
set -euo pipefail
case "${1:-}" in
  -p) exit 0 ;;
  -f)
    printf '%s ALLOTO_TEST_ENDPOINT_PORT=%s\n' "$3" "${ALLOTO_TEST_ENDPOINT_PORT:-unset}" \
      >>"${FAKE_ENV_LOG:?}"
    shift 2
    exec "$@"
    ;;
  *) exit 1 ;;
esac
FAKE_SANDBOX
cat >"$work/fake-python" <<'FAKE_PYTHON'
#!/usr/bin/env bash
printf 'IPv4=EPERM IPv6=EACCES\n'
FAKE_PYTHON
cat >"$work/fake-bin/sips" <<'FAKE_SIPS'
#!/usr/bin/env bash
echo "/fixture"
echo "  pixelWidth: 760"
echo "  pixelHeight: 420"
FAKE_SIPS
cat >"$work/fake-app-regular" <<'FAKE_APP_REGULAR'
#!/usr/bin/env bash
exec sleep 60
FAKE_APP_REGULAR
cat >"$work/fake-app-endpoint" <<'FAKE_APP_ENDPOINT'
#!/usr/bin/env bash
# ALLOTO_TEST_ENDPOINT_PORT
exec sleep 60
FAKE_APP_ENDPOINT
chmod +x "$work/fake-bin/sandbox-exec" "$work/fake-bin/sips" "$work/fake-python" \
  "$work/fake-app-regular" "$work/fake-app-endpoint"

run_variant_smoke() {
  local tag=$1 mode=$2 app=$3 dmg_name=$4 port=${5:-}
  local fake_out="$fake_repo/target/packager/macos-fixture/out"
  local args=(--mode "$mode" --screenshot "$work/variant-$tag.png" \
    --github-summary "$work/variant-$tag.md")
  if [ -n "$port" ]; then
    args+=(--test-endpoint-port "$port")
  fi
  rm -f "$fake_out"/Alloto_*.dmg
  printf 'fixture-dmg' >"$fake_out/$dmg_name"
  cp "$app" "$fake_out/Alloto.app/Contents/MacOS/alloto-desktop"
  chmod +x "$fake_out/Alloto.app/Contents/MacOS/alloto-desktop"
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
    SIPS="$work/fake-bin/sips" \
    XCRUN="$work/fake-bin/xcrun" \
    STRINGS="$work/fake-bin/strings" \
    SANDBOX_EXEC="$work/fake-bin/sandbox-exec" \
    PYTHON="$work/fake-python" \
    FOREGROUND_LOOKUP="$work/fake-foreground" \
    FAKE_DMG_APP="$app" \
    FAKE_ENV_LOG="$work/env-$tag.log" \
    FAKE_CAPTURE_LOG="$work/capture-$tag.log" \
    bash "$fake_scripts/smoke-installed-macos.sh" "${args[@]}"
}

if ! run_variant_smoke endpoint test-endpoint "$work/fake-app-endpoint" "$endpoint_dmg" 0 \
  >"$work/variant-endpoint.log" 2>&1; then
  cat "$work/variant-endpoint.log" >&2
  fail "the test-endpoint variant fixture did not complete"
fi
grep -q 'ok    launched only the installed test-endpoint copy' "$work/variant-endpoint.log" ||
  fail "the test-endpoint variant did not report the installed-copy launch"
grep -q "ok    installed test-endpoint build contains the explicit seam variable" \
  "$work/variant-endpoint.log" || fail "the endpoint marker was not checked before launch"
grep -qF "$endpoint_dmg" "$work/variant-endpoint.md" ||
  fail "the summary did not bind the test-endpoint DMG variant"
endpoint_env=$(cat "$work/env-endpoint.log")
case "$endpoint_env" in
  *"/Applications/Alloto.app/Contents/MacOS/alloto-desktop ALLOTO_TEST_ENDPOINT_PORT=0") ;;
  *) fail "the test-endpoint variant did not launch the exact installed binary with port 0: '$endpoint_env'" ;;
esac

if run_variant_smoke wrong-dmg test-endpoint "$work/fake-app-endpoint" "$regular_dmg" 0 \
  >"$work/variant-wrong-dmg.log" 2>&1; then
  fail "test-endpoint accepted the regular DMG name"
fi
grep -q 'test-endpoint aarch64 DMG variant' "$work/variant-wrong-dmg.log" ||
  fail "missing wrong test-endpoint DMG diagnostic"
[ ! -e "$work/env-wrong-dmg.log" ] || fail "launched a wrongly named test-endpoint DMG"

if run_variant_smoke wrong-regular ordinary "$work/fake-app-regular" "$endpoint_dmg" \
  >"$work/variant-wrong-regular.log" 2>&1; then
  fail "ordinary accepted the test-endpoint DMG name"
fi
grep -q 'regular aarch64 DMG variant' "$work/variant-wrong-regular.log" ||
  fail "missing wrong regular DMG diagnostic"
[ ! -e "$work/env-wrong-regular.log" ] || fail "launched a wrongly named ordinary DMG"

if run_variant_smoke missing-marker test-endpoint "$work/fake-app-regular" "$endpoint_dmg" 0 \
  >"$work/variant-missing-marker.log" 2>&1; then
  fail "test-endpoint accepted an installed binary without the seam marker"
fi
grep -q 'lacks ALLOTO_TEST_ENDPOINT_PORT' "$work/variant-missing-marker.log" ||
  fail "missing absent-marker diagnostic"
[ ! -e "$work/env-missing-marker.log" ] || fail "launched an endpoint variant without the marker"

if run_variant_smoke stray-marker ordinary "$work/fake-app-endpoint" "$regular_dmg" \
  >"$work/variant-stray-marker.log" 2>&1; then
  fail "ordinary accepted an installed binary that contains the seam marker"
fi
grep -q 'contains ALLOTO_TEST_ENDPOINT_PORT' "$work/variant-stray-marker.log" ||
  fail "missing unexpected-marker diagnostic"
[ ! -e "$work/env-stray-marker.log" ] || fail "launched a regular variant that contains the marker"

# 13. The valid-port window-setup lane: inert fixture apps/tools, a real
# loopback fixture and the real macOS sandbox, and a fake OCR/click state
# machine. No real app, credential, or user config is involved.
mkdir -p "$fake_repo/scripts/client-verification" "$work/temp"
ln -s "$work" "$work/temp-parent-alias"
cp "$repo_root/scripts/client-verification/loopback_server.py" \
  "$fake_repo/scripts/client-verification/loopback_server.py"
printf '0' >"$work/window-state"
cat >"$work/fake-window-app" <<'FAKE_WINDOW_APP'
#!/bin/bash
# ALLOTO_TEST_ENDPOINT_PORT
set -euo pipefail
printf '%s\n' "${RUNNER_TEMP:-unset}" >"$TMPDIR/runner-temp-observed"
exec /bin/sleep 60
FAKE_WINDOW_APP
chmod +x "$work/fake-window-app"
mkdir -p "$work/real-home/.claude" "$work/real-home/.codex"
printf 'real-config\n' >"$work/real-home/.claude/settings.json"
cat >"$work/fake-window-screencapture" <<'FAKE_WINDOW_SCREENCAPTURE'
#!/usr/bin/env bash
set -euo pipefail
[ "${1:-}" = "-x" ] || exit 1
shift
[ "${1:-}" = "-o" ] || exit 1
shift
case "${1:-}" in
  -l*) ;;
  *) exit 1 ;;
esac
[ -n "${2:-}" ] || exit 1
printf '%s\n' "$1" >>"${FAKE_CAPTURE_LOG:?}"
printf '\211PNG\r\n\032\n\000\000\000\015IHDR\000\000\002\370\000\000\001\244' >"$2"
FAKE_WINDOW_SCREENCAPTURE
cat >"$work/fake-window-bounds" <<'FAKE_BOUNDS'
#!/usr/bin/env bash
set -euo pipefail
[ "$#" -eq 1 ] || exit 64
printf '{"number": 4242, "pid": %s, "x": 100, "y": 100, "width": 760, "height": 420}\n' "$1"
FAKE_BOUNDS
cat >"$work/fake-pbcopy" <<'FAKE_PBCOPY'
#!/usr/bin/env bash
set -euo pipefail
cat >"${FAKE_PASTEBOARD:?}"
[ -s "$FAKE_PASTEBOARD" ] || exit 1
FAKE_PBCOPY
cat >"$work/fake-action-xcrun" <<'FAKE_ACTION_XCRUN'
#!/usr/bin/env python3
import glob
import hashlib
import json
import os
import shutil
import sys
import urllib.request

args = sys.argv[1:]
if len(args) >= 2 and args[0] == "lipo" and args[1] == "-archs":
    print("arm64")
    sys.exit(0)
if len(args) < 3 or args[0] != "swift":
    sys.exit(64)
script = args[1]
state_path = os.environ["FAKE_SCREEN_STATE"]
with open(state_path, encoding="utf-8") as stream:
    state = int(stream.read().strip())
roots = [
    candidate
    for candidate in glob.glob(os.path.join(os.environ["FAKE_RUN_ROOT"], "alloto-installed-smoke-*"))
    if os.path.exists(os.path.join(candidate, "loopback-fixture.json"))
]
if not roots:
    sys.exit("the fixture run root is missing")
root = sorted(roots)[-1]
with open(os.path.join(root, "loopback-fixture.json"), encoding="utf-8") as stream:
    config = json.load(stream)
screens = {
    0: ["Paste", "Connect Alloto", "Create one"],
    1: ["Continue", "Connect Alloto", "Paste"],
    2: ["Set up", "Clients", "Claude Code"],
    3: ["Undo", "Undo all", "Clients", "Claude Code"],
    4: ["Undo", "Undo all", "Clients", "Claude Code"],
}
if script.endswith("macos-ocr-text.swift"):
    if state == 2:
        with open(os.path.join(root, "loopback-evidence.json"), encoding="utf-8") as stream:
            requests = json.load(stream)["requests"]
        if not any(record["authenticated"] is True and record["status"] == 200 for record in requests):
            sys.exit("OCR ran before the fixture recorded the authenticated request")
    entries = [
        {"text": text, "confidence": 1.0, "x": 20, "y": 20 + index * 30,
         "width": 160, "height": 20}
        for index, text in enumerate(screens[min(state, 4)])
    ]
    print(json.dumps(entries))
    sys.exit(0)
if not script.endswith("macos-input.swift"):
    sys.exit(64)
if len(args) != 5 or args[2] != "click":
    sys.exit(64)
try:
    float(args[3])
    float(args[4])
except ValueError:
    sys.exit(64)


def private_directories(path):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


settings = os.path.join(root, "home", ".claude", "settings.json")
originals = os.path.join(root, "original-settings.json")
if state == 1:
    request = urllib.request.Request(
        config["url"] + "/v1/models",
        headers={"Authorization": "Bearer " + config["api_key"]})
    with urllib.request.urlopen(request, timeout=5) as response:
        if response.status != 200:
            sys.exit("the fixture request was not accepted")
elif state == 2:
    with open(originals, "rb") as stream:
        original = stream.read()
    payload = {
        "env": {
            "KEEP": "original",
            "ANTHROPIC_BASE_URL": config["anthropic_base_url"],
            "ANTHROPIC_AUTH_TOKEN": config["api_key"],
            "ALLOTO_MANAGED": "1",
        },
        "permissions": {"allow": ["Read"]},
    }
    with open(settings, "w", encoding="utf-8") as stream:
        json.dump(payload, stream)
    os.chmod(settings, 0o600)
    state_dir = os.path.join(
        root, "home", "Library", "Application Support", "Alloto", "desktop")
    backups = os.path.join(state_dir, "backups")
    digest = hashlib.sha256(b"claude-code@native").hexdigest()
    mutation = os.path.join(backups, digest, "18f-12345-0")
    rollback = os.path.join(mutation, "rollback")
    files = os.path.join(mutation, "files")
    private_directories(os.path.dirname(state_dir))
    private_directories(state_dir)
    private_directories(backups)
    private_directories(os.path.dirname(mutation))
    private_directories(mutation)
    private_directories(rollback)
    private_directories(files)
    # The same three files the real store leaves after one write.
    for path, mode in ((os.path.join(files, "0.baseline"), 0o400),
                       (os.path.join(rollback, "0.rollback"), 0o400),
                       (os.path.join(rollback, "forward-0"), 0o600)):
        with open(path, "wb") as stream:
            stream.write(original)
        os.chmod(path, mode)
elif state == 3:
    shutil.copyfile(originals, settings)
    os.chmod(settings, 0o600)
with open(state_path, "w", encoding="utf-8") as stream:
    stream.write(str(state + 1))
sys.exit(0)
FAKE_ACTION_XCRUN
chmod +x "$work/fake-window-screencapture" "$work/fake-window-bounds" \
  "$work/fake-pbcopy" "$work/fake-action-xcrun"

run_window_setup_fixture() {
  local fake_out="$fake_repo/target/packager/macos-fixture/out"
  rm -f "$fake_out"/Alloto_*.dmg
  printf 'fixture-dmg' >"$fake_out/Alloto_0.1.0_aarch64-test-endpoint.dmg"
  cp "$work/fake-window-app" "$fake_out/Alloto.app/Contents/MacOS/alloto-desktop"
  chmod +x "$fake_out/Alloto.app/Contents/MacOS/alloto-desktop"
  env \
    HOME="$work/real-home" \
    GITHUB_ACTIONS=true \
    RUNNER_ENVIRONMENT=github-hosted \
    RUNNER_OS=macOS \
    RUNNER_ARCH=ARM64 \
    RUNNER_TEMP="$work/temp-parent-alias/temp/" \
    PATH="$work/fake-bin:$PATH" \
    SHASUM=/usr/bin/shasum \
    HDIUTIL="$work/fake-bin/hdiutil" \
    DITTO="$work/fake-bin/ditto" \
    SIPS="$work/fake-bin/sips" \
    STRINGS="$work/fake-bin/strings" \
    FOREGROUND_LOOKUP="$work/fake-foreground" \
    WINDOW_BOUNDS_LOOKUP="$work/fake-window-bounds" \
    PBCOPY="$work/fake-pbcopy" \
    SANDBOX_EXEC=/usr/bin/sandbox-exec \
    PYTHON="$(command -v python3)" \
    FAKE_DMG_APP="$work/fake-window-app" \
    FAKE_CAPTURE_LOG="$work/window-capture.log" \
    FAKE_SCREEN_STATE="$work/window-state" \
    FAKE_RUN_ROOT="$work/temp" \
    FAKE_PASTEBOARD="$work/pasteboard" \
    bash -c '
set -euo pipefail
SCREENCAPTURE=$1
XCRUN=$2
script=$3
shift 3
. "$script"
main "$@"
' _ "$work/fake-window-screencapture" "$work/fake-action-xcrun" \
    "$fake_scripts/smoke-installed-macos.sh" \
    --mode window-setup \
    --screenshot "$work/window-setup.png" \
    --github-summary "$work/window-setup.md"
}

if ! run_window_setup_fixture >"$work/window-setup.log" 2>&1; then
  cat "$work/window-setup.log" >&2
  fail "the inert window-setup fixture lane did not complete"
fi
grep -q 'ok    the installed ordinary window tested the synthetic key' "$work/window-setup.log" ||
  fail "the window-setup lane did not report its file-backed result"
grep -q 'fixture: 1 authenticated GET /v1/models request' "$work/window-setup.log" ||
  fail "the window-setup lane did not assert the loopback Models request"
grep -q 'configured settings: exact Claude auth/base/managed fields' "$work/window-setup.log" ||
  fail "the window-setup lane did not assert the exact configured auth fields"
grep -q 'mode=400, and the moved original rollback/forward-0, mode=600, all hold exact original bytes' \
  "$work/window-setup.log" || fail "the window-setup lane did not prove the three private backups"
grep -q 'restored settings: exact original bytes' "$work/window-setup.log" ||
  fail "the window-setup lane did not assert the exact restored bytes"
grep -q 'only IPv4 TCP to the fixture port was allowed inside' "$work/window-setup.log" ||
  fail "the window-setup lane did not observe the bounded IPv4 loopback controls"
grep -q 'Observed real-root confinement:' "$work/window-setup.log" ||
  fail "the window-setup lane did not observe real-root confinement"
grep -q 'Real runner client configuration' "$work/window-setup.md" &&
  fail "the smoke summary claimed the workflow-level real-config hash"
grep -q 'visual record only' "$work/window-setup.md" ||
  fail "the window-setup summary did not limit the screenshot to a visual record"
for launch_observation in "$work"/temp/alloto-installed-smoke-*/tmp/runner-temp-observed; do
  [ "$(cat "$launch_observation")" = "$(cd "$work/temp" && pwd -P)" ] ||
    fail "the installed fixture app did not receive canonical RUNNER_TEMP"
done
fixture_key=$(python3 -I -B -c '
import glob
import json
import os
import sys
roots = [
    candidate
    for candidate in glob.glob(os.path.join(sys.argv[1], "alloto-installed-smoke-*"))
    if os.path.exists(os.path.join(candidate, "loopback-fixture.json"))
]
with open(os.path.join(sorted(roots)[-1], "loopback-fixture.json"), encoding="utf-8") as stream:
    print(json.load(stream)["api_key"])
' "$work/temp")
[ -n "$fixture_key" ] || fail "the fixture did not publish a synthetic key"
[ "$(cat "$work/pasteboard")" = "$fixture_key" ] ||
  fail "the fixture key was not placed on the pasteboard through the fake pbcopy"
[ "$(cat "$work/window-state")" = "4" ] ||
  fail "the fake window state machine did not receive exactly four clicks"
if grep -qF -- "$fixture_key" "$work/window-setup.log" "$work/window-setup.md"; then
  fail "the synthetic fixture key was printed"
fi

# 14. Fixture readiness must not wait on the reverse-DNS lookup that
# `http.server.HTTPServer.server_bind` performs for the bound address. A hosted
# run stalled that lookup past the readiness budget, so the fixture stayed alive
# and silent and the lane failed before any launch. This stand-in stalls every
# `socket.getfqdn` call; the fixture must still publish its private
# configuration inside the unchanged budget, and the stand-in itself must be
# proven to stall so the check cannot pass vacuously.
real_python=$(command -v python3)
cat >"$work/stalled-resolver-python" <<STALLED_RESOLVER
#!/usr/bin/env python3
import os
import subprocess
import sys

real = "$real_python"
stall = os.environ.get("STALLED_RESOLVER_SECONDS", "12")
program = None
if sys.argv[1:4] == ["-I", "-B", "-"]:
    program = (
        "import socket, time\n"
        'socket.getfqdn = lambda *args, **kwargs: (time.sleep(%s), "stalled")[1]\n'
        % stall
    ) + sys.stdin.read()
    completed = subprocess.run([real, *sys.argv[1:]], input=program, text=True)
    sys.exit(completed.returncode)
os.execv(real, [real, *sys.argv[1:]])
STALLED_RESOLVER
chmod +x "$work/stalled-resolver-python"
if ! STALLED_RESOLVER_SECONDS=1 "$work/stalled-resolver-python" -I -B - \
  >"$work/stalled-resolver-probe.log" 2>&1 <<'PROBE'
import socket
import time

started = time.monotonic()
name = socket.getfqdn("127.0.0.1")
elapsed = time.monotonic() - started
if name != "stalled" or elapsed < 1:
    raise SystemExit(f"stalled resolver stand-in is not armed: {name} {elapsed:.1f}s")
print(f"stalled resolver stand-in armed: {name} {elapsed:.1f}s")
PROBE
then
  cat "$work/stalled-resolver-probe.log" >&2
  fail "the stalled-resolver stand-in did not stall socket.getfqdn"
fi
resolver_root="$work/fixture-stalled-resolver"
mkdir -m 700 "$resolver_root"
if ! env PYTHON="$work/stalled-resolver-python" bash -c '
set -euo pipefail
. "$1"
start_loopback_fixture "$2" "$3" || exit 1
stop_loopback_fixture "$3"
' _ "$script" "$fake_repo" "$resolver_root" \
  >"$work/stalled-resolver-fixture.log" 2>&1; then
  cat "$work/stalled-resolver-fixture.log" >&2
  fail "the fixture did not publish its configuration behind a stalled resolver"
fi
if ! python3 -I -B - "$resolver_root/loopback-fixture.json" \
  "$fake_repo/scripts/client-verification" <<'PUBLISHED'
import json
import sys

sys.path.insert(0, sys.argv[2])
import loopback_server

with open(sys.argv[1], encoding="utf-8") as stream:
    config = json.load(stream)
assert config["api_key"] == loopback_server.TEST_API_KEY, "unexpected fixture key"
assert config["model"] == loopback_server.TEST_MODEL, "unexpected fixture model"
assert config["loopback_only"] is True, "the fixture is not loopback-only"
assert config["anthropic_base_url"].startswith("http://127.0.0.1:"), "not loopback"
print("stalled-resolver fixture published the fixed loopback configuration")
PUBLISHED
then
  fail "the stalled-resolver fixture did not publish its private configuration"
fi
grep -q . "$resolver_root/loopback-evidence.json" || fail "the stalled-resolver fixture published no evidence"
if grep -qF -- "$(python3 -I -B -c '
import json
import sys
with open(sys.argv[1], encoding="utf-8") as stream:
    print(json.load(stream)["api_key"])
' "$resolver_root/loopback-fixture.json")" "$work/stalled-resolver-fixture.log"; then
  fail "the stalled-resolver fixture printed its synthetic key"
fi

echo "PASS: installed smoke fixtures, containment, hosted refusal, and static contracts are inert and fail closed"
