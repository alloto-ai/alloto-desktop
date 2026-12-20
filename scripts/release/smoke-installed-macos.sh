#!/usr/bin/env bash
# Installed-package smoke for the macOS DMG prototype (manual, non-release).
#
# Consumes exactly one fresh package attempt produced by
# scripts/release/package-macos.sh, mounts its DMG read-only, copies Alloto.app
# into a throwaway per-run Applications root, and launches that installed copy
# with the D0 probe flags. The artifact chain is bound by SHA-256:
#
#   DMG bytes -> packaged app executable -> DMG-mounted executable
#             -> installed executable -> the process launched for the probe
#
# The job only succeeds after the probe marker is observed, the probe window is
# proven to be owned by the launched PID, that exact window is captured (never
# the surrounding desktop), and the D0 PNG validator accepts the image.
# Evidence (digests, installed path, window identity, screenshot digest) goes
# to stdout and optionally to GITHUB_STEP_SUMMARY.
#
# Boundaries:
#   * no build-tree app is launched; only the installed copy is,
#   * only the on-screen window owned by the launched PID is captured; a runner
#     that cannot prove exactly one such window fails closed, and full-desktop
#     content is never uploaded,
#   * no update is staged, promoted, activated, rolled back, or downloaded,
#   * no signing, notarization, upload of installers, or publication happens,
#   * no Windows installer is executed (see the workflow header for why), and
#   * it refuses to run outside a fresh GitHub-hosted arm64 macOS runner.
#
# Usage:
#   bash scripts/release/smoke-installed-macos.sh \
#     --validator target/debug/check-probe-screenshot \
#     --screenshot "$RUNNER_TEMP/alloto-installed-smoke.png" \
#     [--github-summary "$GITHUB_STEP_SUMMARY"]
#
# The run root stays under RUNNER_TEMP for inspection; it contains the installed
# app, the isolated HOME/XDG/TMPDIR roots, and the probe logs. The screenshot is
# written to the path given by --screenshot (already outside the run root).

SHASUM=${SHASUM:-/usr/bin/shasum}
HDIUTIL=${HDIUTIL:-/usr/bin/hdiutil}
DITTO=${DITTO:-/usr/bin/ditto}
SCREENCAPTURE=${SCREENCAPTURE:-/usr/sbin/screencapture}
SIPS=${SIPS:-/usr/bin/sips}
XCRUN=${XCRUN:-xcrun}
WINDOW_LOOKUP=${WINDOW_LOOKUP:-}
PYTHON=${PYTHON:-python3}
SANDBOX_EXEC=${SANDBOX_EXEC:-/usr/bin/sandbox-exec}
MOUNTED=0
APP_PID=""
FIXTURE_PID=""
MOUNT_POINT=""

usage() {
  cat <<'USAGE'
Usage: bash scripts/release/smoke-installed-macos.sh \
         --mode probe --validator PATH --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode ordinary --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode test-endpoint --fixture-port PORT --screenshot PATH \
         [--github-summary PATH]

Mounts the single fresh macOS DMG attempt read-only, installs Alloto.app into a
throwaway root, launches the installed executable (never the build-tree binary)
under an isolated HOME and an OS network sandbox, proves exactly one on-screen
window is owned by the launched PID before and after capture, and records the
digest chain. Refuses to run outside a fresh GitHub-hosted arm64 macOS runner.

Modes:
  probe          Existing D0 behaviour: launch with the probe marker flags and
                 require the PNG validator to accept the marker row.
  ordinary       Launch the regular installed app with zero arguments; prove and
                 capture the ordinary window. The sandbox denies all IP network.
  test-endpoint  Launch the explicit test-only installed-smoke build with zero
                 arguments, allow only the literal 127.0.0.1:PORT fixture, and
                 require one matching GET, the rendered fixture model, and its
                 disappearance after a key change. Interaction is synthetic
                 GPUI PlatformInput, not native keyboard/mouse proof.
USAGE
}

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

require_hosted() {
  [ "${GITHUB_ACTIONS:-}" = "true" ] ||
    { echo "FAIL: refusing to mount or launch a package outside GitHub Actions" >&2; return 1; }
  [ "${RUNNER_ENVIRONMENT:-}" = "github-hosted" ] ||
    { echo "FAIL: refusing to run on a non GitHub-hosted runner" >&2; return 1; }
  [ "${RUNNER_OS:-}" = "macOS" ] ||
    { echo "FAIL: this installed smoke is macOS-only" >&2; return 1; }
  [ "$(uname -s)" = "Darwin" ] ||
    { echo "FAIL: this installed smoke requires macOS" >&2; return 1; }
  [ "$(uname -m)" = "arm64" ] ||
    { echo "FAIL: this installed smoke is pinned to an arm64 macos-15 runner" >&2; return 1; }
}

canonical_dir() {
  local path=$1
  [ -d "$path" ] || { echo "FAIL: not a directory: $path" >&2; return 1; }
  (cd "$path" && pwd -P)
}

canonical_file() {
  local path=$1 parent
  [ -e "$path" ] || { echo "FAIL: missing path: $path" >&2; return 1; }
  parent=$(canonical_dir "$(dirname "$path")") || return 1
  printf '%s/%s\n' "$parent" "$(basename "$path")"
}

# Resolve a path that is allowed not to exist yet (the screenshot is written
# later), while still refusing a missing or redirected parent directory.
canonical_target() {
  local path=$1 parent
  case "$path" in
    /*) ;;
    *) echo "FAIL: expected an absolute path: $path" >&2; return 1 ;;
  esac
  parent=$(canonical_dir "$(dirname "$path")") || return 1
  printf '%s/%s\n' "$parent" "$(basename "$path")"
}

require_regular_file() {
  local path=$1 label=$2
  [ -e "$path" ] || { echo "FAIL: $label is missing: $path" >&2; return 1; }
  [ ! -L "$path" ] || { echo "FAIL: $label must not be a symlink: $path" >&2; return 1; }
  [ -f "$path" ] || { echo "FAIL: $label is not a regular file: $path" >&2; return 1; }
}

require_within() {
  local root=$1 path=$2 label=$3 canonical_root canonical_path
  canonical_root=$(canonical_dir "$root") || return 1
  canonical_path=$(canonical_file "$path") || return 1
  case "$canonical_path" in
    "$canonical_root"/*) ;;
    *) echo "FAIL: $label is outside the isolated root: $canonical_path" >&2; return 1 ;;
  esac
  printf '%s\n' "$canonical_path"
}

digest_file() {
  local path=$1 value
  require_regular_file "$path" "digest input" || return 1
  value=$("$SHASUM" -a 256 "$path" | awk '{print $1}')
  [ "${#value}" -eq 64 ] || { echo "FAIL: unexpected SHA-256 output for $path: '$value'" >&2; return 1; }
  case "$value" in
    *[!0-9a-f]*) echo "FAIL: non-hex SHA-256 output for $path: '$value'" >&2; return 1 ;;
  esac
  printf '%s\n' "$value"
}

file_size() {
  local path=$1 size
  require_regular_file "$path" "size input" || return 1
  size=$(wc -c <"$path" | tr -d ' ')
  [ -n "$size" ] || { echo "FAIL: could not read a size for $path" >&2; return 1; }
  printf '%s\n' "$size"
}

find_attempt() {
  local repo_root=$1 stage candidate count attempt
  stage="$repo_root/target/packager"
  [ -e "$stage" ] || { echo "FAIL: no packaging staging root: $stage" >&2; return 1; }
  [ -d "$stage" ] || { echo "FAIL: packaging staging root is not a directory: $stage" >&2; return 1; }
  [ ! -L "$stage" ] || { echo "FAIL: packaging staging root must not be a symlink: $stage" >&2; return 1; }
  count=0
  attempt=""
  for candidate in "$stage"/macos-*; do
    [ -e "$candidate" ] || continue
    [ -d "$candidate" ] || { echo "FAIL: unexpected non-directory attempt: $candidate" >&2; return 1; }
    [ ! -L "$candidate" ] || { echo "FAIL: packaging attempt must not be a symlink: $candidate" >&2; return 1; }
    count=$((count + 1))
    attempt=$candidate
  done
  [ "$count" -eq 1 ] ||
    { echo "FAIL: expected exactly one fresh macOS packaging attempt under $stage, found $count" >&2; return 1; }
  printf '%s\n' "$attempt"
}

find_dmg() {
  local out=$1 candidate count dmg
  count=0
  dmg=""
  for candidate in "$out"/Alloto_*.dmg; do
    [ -e "$candidate" ] || continue
    require_regular_file "$candidate" "DMG" || return 1
    count=$((count + 1))
    dmg=$candidate
  done
  [ "$count" -eq 1 ] ||
    { echo "FAIL: expected exactly one packaged DMG under $out, found $count" >&2; return 1; }
  printf '%s\n' "$dmg"
}

lookup_window() {
  local repo_root=$1 pid=$2
  if [ -n "$WINDOW_LOOKUP" ]; then
    "$WINDOW_LOOKUP" "$pid"
  else
    "$XCRUN" swift "$repo_root/scripts/release/macos-window-id.swift" "$pid"
  fi
}

# Prove the tracked process owns exactly one normal, on-screen window. The
# helper filters by PID, and this shell check independently verifies the owner
# PID and dimensions it reports, so a wrong-owner or ambiguous result fails
# closed instead of capturing an unrelated window.
prove_window() {
  local repo_root=$1 pid=$2 line window_id owner width height extra
  line=$(lookup_window "$repo_root" "$pid") || return 1
  [ "$(printf '%s\n' "$line" | wc -l | tr -d ' ')" -eq 1 ] ||
    { echo "FAIL: window lookup must print exactly one line" >&2; return 1; }
  window_id=""
  owner=""
  width=""
  height=""
  extra=""
  read -r window_id owner width height extra <<EOF
$line
EOF
  [ -z "$extra" ] ||
    { echo "FAIL: window lookup must print '<id> <owner> <width> <height>': '$line'" >&2; return 1; }
  case "$window_id$owner$width$height" in
    '' | *[!0-9]*) echo "FAIL: window lookup returned non-numeric fields: '$line'" >&2; return 1 ;;
  esac
  [ "$window_id" -gt 0 ] || { echo "FAIL: invalid window id: '$line'" >&2; return 1; }
  [ "$width" -gt 0 ] && [ "$height" -gt 0 ] ||
    { echo "FAIL: window has no positive capture bounds: '$line'" >&2; return 1; }
  [ "$owner" -eq "$pid" ] ||
    { echo "FAIL: window $window_id belongs to pid $owner, not the tracked pid $pid" >&2; return 1; }
  printf '%s %s %s %s\n' "$window_id" "$owner" "$width" "$height"
}

cleanup() {
  if [ -n "$APP_PID" ] && kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
  if [ -n "$FIXTURE_PID" ] && kill -0 "$FIXTURE_PID" 2>/dev/null; then
    kill "$FIXTURE_PID" 2>/dev/null || true
    wait "$FIXTURE_PID" 2>/dev/null || true
  fi
  if [ "$MOUNTED" -eq 1 ] && [ -n "$MOUNT_POINT" ]; then
    "$HDIUTIL" detach "$MOUNT_POINT" >/dev/null 2>&1 ||
      "$HDIUTIL" detach -force "$MOUNT_POINT" >/dev/null 2>&1 || true
  fi
}

# Write a sandbox profile that keeps the ordinary app offline. With an allow
# port, only the exact literal loopback endpoint may be dialed; every other
# outbound and inbound IP connection is denied. File and window operations keep
# the default policy so the app can read its own bundle and paint.
write_network_sandbox() {
  local profile=$1 allow_port=${2:-}
  {
    echo '(version 1)'
    echo '(allow default)'
    echo '(deny network-outbound)'
    echo '(deny network-inbound)'
    if [ -n "$allow_port" ]; then
      # sandbox-exec accepts only `*` or `localhost` as a network host.
      printf '(allow network-outbound (remote ip "localhost:%s"))\n' "$allow_port"
    fi
  } >"$profile"
}

require_sandbox() {
  [ -x "$SANDBOX_EXEC" ] ||
    { echo "FAIL: the OS egress proof requires sandbox-exec: $SANDBOX_EXEC" >&2; return 1; }
  "$SANDBOX_EXEC" -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 ||
    { echo "FAIL: sandbox-exec cannot run a trivial profile" >&2; return 1; }
}

# Reachable control: the same probe connects to a non-fixture loopback port
# outside the sandbox, then is denied inside. This proves the profile is active
# when the app is launched, instead of merely assuming it.
prove_sandbox_denies_other_loopback() {
  local root=$1 profile=$2 allowed=$3 control pid i
  control=$((allowed + 1))
  [ "$control" -le 65535 ] ||
    { echo "FAIL: no control port above the fixture port $allowed" >&2; return 1; }
  "$PYTHON" -B -c 'import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(("127.0.0.1",int(sys.argv[1]))); s.listen(1)
print("control-listening",flush=True)
time.sleep(60)' "$control" >"$root/control-listener.log" 2>&1 &
  pid=$!
  for i in $(seq 1 10); do
    grep -qx 'control-listening' "$root/control-listener.log" 2>/dev/null && break
    sleep 1
  done
  if ! grep -qx 'control-listening' "$root/control-listener.log" 2>/dev/null; then
    kill "$pid" 2>/dev/null || true
    echo "FAIL: the control listener did not start on 127.0.0.1:$control" >&2
    return 1
  fi
  if ! "$PYTHON" -B -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",int(sys.argv[1]))); print("connected")' "$control" >"$root/control-outside.log" 2>&1 ||
    ! grep -qx 'connected' "$root/control-outside.log"; then
    kill "$pid" 2>/dev/null || true
    echo "FAIL: the control port $control was not reachable outside the sandbox" >&2
    return 1
  fi
  if "$SANDBOX_EXEC" -f "$profile" "$PYTHON" -B -c 'import socket,sys; s=socket.socket(); s.settimeout(2); s.connect(("127.0.0.1",int(sys.argv[1]))); print("connected")' "$control" >"$root/control-inside.log" 2>&1; then
    kill "$pid" 2>/dev/null || true
    echo "FAIL: the sandbox allowed the non-fixture loopback port $control" >&2
    return 1
  fi
  if ! grep -qiE 'operation not permitted|permissionerror|denied' "$root/control-inside.log"; then
    kill "$pid" 2>/dev/null || true
    cat "$root/control-inside.log" >&2 || true
    echo "FAIL: the sandbox control failed for an unrelated reason" >&2
    return 1
  fi
  kill "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

wait_for_window() {
  local repo_root=$1 pid=$2 seconds=$3 i line
  for ((i = 0; i < seconds; i++)); do
    if line=$(prove_window "$repo_root" "$pid" 2>/dev/null); then
      printf '%s\n' "$line"
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 1
  done
  return 1
}

wait_for_evidence_complete() {
  local file=$1 seconds=$2 i
  for ((i = 0; i < seconds; i++)); do
    if [ -f "$file" ]; then
      grep -qx 'complete=true' "$file" && return 0
      grep -qx 'complete=false' "$file" && return 1
    fi
    sleep 1
  done
  return 1
}

require_evidence() {
  local file=$1 expected=$2
  if ! grep -qxF -- "$expected" "$file"; then
    echo "FAIL: evidence file is missing '$expected': $file" >&2
    cat "$file" >&2 2>/dev/null || true
    return 1
  fi
}

# The window-only capture must be a real, nonempty PNG. Reading its dimensions
# also catches a truncated or mislabelled image before any summary is written.
require_png_dimensions() {
  local path=$1 width height
  width=$("$SIPS" -g pixelWidth "$path" 2>/dev/null | awk '/pixelWidth/ {print $2; exit}')
  height=$("$SIPS" -g pixelHeight "$path" 2>/dev/null | awk '/pixelHeight/ {print $2; exit}')
  case "$width$height" in
    '' | *[!0-9]*)
      echo "FAIL: could not read PNG dimensions: $path" >&2
      return 1
      ;;
  esac
  [ "$width" -gt 0 ] && [ "$height" -gt 0 ] ||
    { echo "FAIL: PNG dimensions are not positive: $path" >&2; return 1; }
  printf '%sx%s\n' "$width" "$height"
}

# The evidence and fixture log carry booleans only. Refuse credential-shaped
# text rather than trusting that no field ever gained a secret.
assert_secret_free() {
  local file=$1
  if grep -qiE 'bearer|authorization:|sk-[a-z0-9]' "$file"; then
    echo "FAIL: evidence/log contains credential-shaped text: $file" >&2
    return 1
  fi
  [ "$(file_size "$file")" -le 4096 ] ||
    { echo "FAIL: evidence/log is unexpectedly large: $file" >&2; return 1; }
}

# Shared ordinary-window launch for the two non-probe variants. It always uses
# the installed copy, zero arguments, an isolated HOME, and the sandbox profile.
run_installed_window() {
  local repo_root=$1 root=$2 installed_path=$3 installed_digest=$4
  local packaged_digest=$5 mounted_digest=$6 dmg=$7 dmg_bytes=$8 dmg_digest=$9
  local mode=${10} screenshot_path=${11} summary=${12} fixture_port=${13}
  local home_root="$root/home" state_root="$root/app-state" tmp_root="$root/tmp"
  local out_log="$root/app.out.log" err_log="$root/app.err.log"
  local profile="$root/network.sb"
  local evidence="$home_root/alloto-installed-smoke-evidence.txt"
  local fixture_log="$root/loopback-fixture.log"
  local fixture_pid="" window_line window_id i

  require_sandbox || fail "the OS egress proof is unavailable"
  if [ "$mode" = "test-endpoint" ]; then
    write_network_sandbox "$profile" "$fixture_port"
    prove_sandbox_denies_other_loopback "$root" "$profile" "$fixture_port" ||
      fail "the network sandbox control failed"
    "$PYTHON" -B "$repo_root/scripts/release/tests/loopback_fixture.py" \
      --port "$fixture_port" --log "$fixture_log" \
      >"$root/fixture.out.log" 2>"$root/fixture.err.log" &
    fixture_pid=$!
    FIXTURE_PID=$fixture_pid
    for i in $(seq 1 15); do
      grep -qx 'listening=true' "$fixture_log" 2>/dev/null && break
      kill -0 "$fixture_pid" 2>/dev/null || break
      sleep 1
    done
    if ! grep -qx 'listening=true' "$fixture_log" 2>/dev/null; then
      cat "$root/fixture.err.log" >&2 2>/dev/null || true
      fail "the loopback fixture did not listen on 127.0.0.1:$fixture_port"
    fi
  else
    write_network_sandbox "$profile"
  fi

  echo "Launching the installed copy with no arguments under isolated HOME roots and the OS network sandbox"
  (
    exec env \
      HOME="$home_root" \
      CFFIXED_USER_HOME="$home_root" \
      TMPDIR="$tmp_root/" \
      XDG_CONFIG_HOME="$state_root/config" \
      XDG_CACHE_HOME="$state_root/cache" \
      XDG_DATA_HOME="$state_root/data" \
      XDG_STATE_HOME="$state_root/state" \
      "$SANDBOX_EXEC" -f "$profile" "$installed_path"
  ) >"$out_log" 2>"$err_log" &
  APP_PID=$!

  window_line=$(wait_for_window "$repo_root" "$APP_PID" 45) || {
    cat "$out_log" "$err_log" 2>/dev/null || true
    fail "could not prove the installed app owns exactly one on-screen window"
  }
  window_id=${window_line%% *}
  echo "Proven window: $window_line (owner pid $APP_PID)"

  if [ "$mode" = "test-endpoint" ]; then
    if ! wait_for_evidence_complete "$evidence" 75; then
      cat "$evidence" >&2 2>/dev/null || true
      cat "$out_log" "$err_log" 2>/dev/null || true
      fail "the installed interaction did not write complete evidence"
    fi
    local captured_window_line
    captured_window_line=$(prove_window "$repo_root" "$APP_PID") ||
      fail "the owned window could not be re-proven after the interaction"
    [ "$captured_window_line" = "$window_line" ] ||
      fail "the owned window changed identity during the interaction"
    for expected in \
      "schema=1" \
      "mode=installed-interaction" \
      "typed_key=true" \
      "test_clicked=true" \
      "valid_seen=true" \
      "catalog_models=2" \
      "model_rendered_before=true" \
      "changed_key=true" \
      "catalog_cleared=true" \
      "model_rendered_after=false" \
      "complete=true" \
      "failed=none"; do
      require_evidence "$evidence" "$expected" || fail "installed interaction evidence is incomplete"
    done
    assert_secret_free "$evidence" || fail "installed interaction evidence is not secret-free"
    for expected in \
      "listening=true" \
      "requests=1" \
      "method=GET" \
      "path=/v1/models" \
      "host_matches=true" \
      "authorization_matches=true"; do
      require_evidence "$fixture_log" "$expected" || fail "the loopback fixture log is incomplete"
    done
    assert_secret_free "$fixture_log" || fail "the loopback fixture log is not secret-free"
    echo "Observed interaction evidence:"
    cat "$evidence"
    echo "Observed loopback fixture log:"
    cat "$fixture_log"
  else
    sleep 2
    kill -0 "$APP_PID" 2>/dev/null || fail "the installed app exited before the window capture"
  fi

  kill -0 "$APP_PID" 2>/dev/null || fail "the installed app exited before the window capture"
  "$SCREENCAPTURE" -x "-l$window_id" "$screenshot_path" ||
    fail "screencapture failed for the proven window $window_id"
  kill -0 "$APP_PID" 2>/dev/null || fail "the installed app exited after the window capture"
  local captured_window_line
  captured_window_line=$(prove_window "$repo_root" "$APP_PID") ||
    fail "could not re-prove the window owner after capture"
  [ "$captured_window_line" = "$window_line" ] ||
    fail "the proven window changed identity or owner during capture; refusing the image"
  [ -s "$screenshot_path" ] || fail "screenshot is empty: $screenshot_path"
  local png_dimensions
  png_dimensions=$(require_png_dimensions "$screenshot_path") ||
    fail "screenshot is not a readable nonempty PNG: $screenshot_path"

  # A second request, a late DNS attempt, or a delayed retry must not appear.
  if [ "$mode" = "test-endpoint" ]; then
    sleep 1
    require_evidence "$fixture_log" "requests=1" ||
      fail "the loopback fixture observed more than one request"
    [ "$(grep -c '^requests=' "$fixture_log")" -eq 1 ] ||
      fail "the loopback fixture log is ambiguous"
  fi

  local screenshot_bytes screenshot_digest
  screenshot_bytes=$(file_size "$screenshot_path")
  screenshot_digest=$(digest_file "$screenshot_path")
  echo "Screenshot: $screenshot_path"
  echo "  bytes  $screenshot_bytes"
  echo "  sha256 $screenshot_digest"

  if kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
  fi
  wait "$APP_PID" 2>/dev/null || true
  APP_PID=""
  if [ -n "$fixture_pid" ]; then
    kill "$fixture_pid" 2>/dev/null || true
    wait "$fixture_pid" 2>/dev/null || true
    FIXTURE_PID=""
  fi

  if [ -n "$summary" ]; then
    {
      echo "### Installed window smoke: $mode"
      echo ""
      if [ "$mode" = "ordinary" ]; then
        echo "Variant: regular installed package, zero arguments, no endpoint override."
        echo "The OS sandbox denied all inbound and outbound IP connections for the launch."
      else
        echo "Variant: explicit test-only \`installed-smoke\` package, zero arguments."
        echo "Endpoint: literal \`127.0.0.1:$fixture_port\` only; a reachable control on 127.0.0.1:$((fixture_port + 1)) was denied by the same sandbox profile."
        echo "Interaction: synthetic GPUI PlatformInput hit-testing/clicks and typed keys inside the test-only build; this is **not** native keyboard/mouse proof."
        echo "Loopback evidence: exactly one GET /v1/models with a matching synthetic bearer and host; booleans only, no key material."
        echo "Model evidence: the fixture model row was rendered before a key change and was absent after it."
      fi
      echo ""
      echo "- package DMG: \`$(basename "$dmg")\`"
      echo "- DMG bytes: $dmg_bytes"
      echo "- DMG sha256: \`$dmg_digest\`"
      echo "- packaged app executable sha256: \`$packaged_digest\`"
      echo "- DMG-mounted executable sha256: \`$mounted_digest\`"
      echo "- installed app executable: \`$installed_path\`"
      echo "- installed executable sha256: \`$installed_digest\`"
      echo "- owned window: \`$window_line\` (window id, owner PID, width, height)"
      echo "- capture scope: that owned window only via \`screencapture -l\`; no full-desktop capture"
      echo "- window proof: the same PID-owned window was proven before, during, and after capture"
      echo "- screenshot: \`$(basename "$screenshot_path")\`, $screenshot_bytes bytes, sha256 \`$screenshot_digest\` (retained on the disposable runner; not uploaded)"
      echo "- captured PNG dimensions: $png_dimensions; the image came from the proven PID-owned window id only"
      echo "- installed-app minimum OS check: PASS (exactly macOS 12.0.0)"
      echo "- launch path: installed copy only; the build-tree app was never launched"
      echo ""
      echo "#### Explicitly not claimed"
      echo ""
      echo "- synthetic PlatformInput interaction is not native keyboard/mouse or accessibility proof"
      echo "- the window proof is unique on-screen layer-0 ownership after the app activates itself; a separate native key-window/frontmost assertion is not claimed"
      echo "- no updater staging, promotion, activation, two-version upgrade, or rollback"
      echo "- no signing, notarization, Gatekeeper/quarantine trial, image upload, log upload, installer upload, or publication"
      echo "- no real client configuration, native keychain, or native clipboard is read"
      echo "- Windows installation/launch remains unproven"
      echo ""
    } >>"$summary"
  fi

  echo "ok    launched only the installed copy with zero arguments, proved the owned window, and captured that window"
  echo "      mode=$mode; no upload, publication, updater activation, or real user data was used"
}

write_summary() {
  local summary=$1 target=$2 dmg=$3 dmg_bytes=$4 dmg_digest=$5 packaged_digest=$6
  local mounted_digest=$7 installed_path=$8 installed_digest=$9 root=${10}
  local marker_digest=${11} screenshot=${12} screenshot_bytes=${13} screenshot_digest=${14}
  local window_line=${15}
  {
    echo "### Installed package smoke: $target"
    echo ""
    echo "#### Observed binding (unsigned, local, unpublished)"
    echo ""
    echo "- package DMG: \`$(basename "$dmg")\`"
    echo "- DMG bytes: $dmg_bytes"
    echo "- DMG sha256: \`$dmg_digest\`"
    echo "- packaged app executable sha256: \`$packaged_digest\`"
    echo "- DMG-mounted executable sha256: \`$mounted_digest\` (matched the packaged executable)"
    echo "- installed app executable: \`$installed_path\`"
    echo "- installed executable sha256: \`$installed_digest\` (matched the DMG-mounted executable)"
    echo "- probe marker sha256: \`$marker_digest\` (frame_callback=observed; process alive at marker and screenshot)"
    echo "- captured window: \`$window_line\` (window id, owner PID, width, height)"
    echo "- capture scope: that owned window only via \`screencapture -l\`; no full-desktop capture"
    echo "- window proof: the same PID-owned window was proven before and after capture; the process stayed alive"
    echo "- screenshot: \`$(basename "$screenshot")\`, $screenshot_bytes bytes, sha256 \`$screenshot_digest\`"
    echo "- screenshot validator: PASS (probe background and all three marker blocks)"
    echo "- installed-app minimum OS check: PASS (exactly macOS 12.0.0)"
    echo "- launch path: installed copy only; the build tree app was never launched"
    echo "- run root (retained on the disposable runner): \`$root\`"
    echo ""
    echo "#### Explicitly not claimed"
    echo ""
    echo "- no updater staging, promotion, activation, two-version upgrade, or rollback"
    echo "- no signing, notarization, Gatekeeper/quarantine trial, upload, or publication"
    echo "- no Windows installer was executed; Windows installation/launch remains unproven"
    echo "- fresh disposable runner with isolated HOME/XDG/TMPDIR; no real client config or credentials are read"
    echo ""
  } >>"$summary"
}

main() {
  set -euo pipefail
  local validator="" screenshot="" summary="" mode="probe" fixture_port=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --validator)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        validator=$2
        shift 2
        ;;
      --screenshot)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        screenshot=$2
        shift 2
        ;;
      --mode)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        mode=$2
        shift 2
        ;;
      --fixture-port)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        fixture_port=$2
        shift 2
        ;;
      --github-summary)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        summary=$2
        shift 2
        ;;
      --help | -h)
        usage
        return 0
        ;;
      *)
        echo "FAIL: unknown argument: $1" >&2
        usage >&2
        return 2
        ;;
    esac
  done
  case "$mode" in
    probe | ordinary | test-endpoint) ;;
    *) echo "FAIL: --mode must be probe, ordinary, or test-endpoint: $mode" >&2; return 2 ;;
  esac
  if [ "$mode" = "probe" ]; then
    [ -n "$validator" ] || { echo "FAIL: --validator is required for --mode probe" >&2; return 2; }
  else
    [ -z "$validator" ] ||
      { echo "FAIL: --validator is only valid with --mode probe" >&2; return 2; }
  fi
  if [ "$mode" = "test-endpoint" ]; then
    case "$fixture_port" in
      '' | *[!0-9]*) echo "FAIL: --fixture-port must be a nonzero integer" >&2; return 2 ;;
    esac
    [ "$fixture_port" -gt 0 ] && [ "$fixture_port" -le 65534 ] ||
      { echo "FAIL: --fixture-port must be 1..65534" >&2; return 2; }
  elif [ -n "$fixture_port" ]; then
    echo "FAIL: --fixture-port is only valid with --mode test-endpoint" >&2
    return 2
  fi
  [ -n "$screenshot" ] || { echo "FAIL: --screenshot is required" >&2; return 2; }
  case "$screenshot" in
    /*) ;;
    *) echo "FAIL: --screenshot must be an absolute path" >&2; return 2 ;;
  esac
  [ -n "${RUNNER_TEMP:-}" ] || { echo "FAIL: RUNNER_TEMP is required" >&2; return 2; }
  case "$RUNNER_TEMP" in
    /*) ;;
    *) echo "FAIL: RUNNER_TEMP must be absolute: $RUNNER_TEMP" >&2; return 2 ;;
  esac

  require_hosted
  local repo_root validator_path="" screenshot_path
  repo_root=$(canonical_dir "$(dirname "${BASH_SOURCE[0]}")/../..")
  if [ "$mode" = "probe" ]; then
    validator_path=$(canonical_file "$validator")
    [ -f "$validator_path" ] && [ -x "$validator_path" ] ||
      fail "validator is not an executable file: $validator_path"
  fi
  screenshot_path=$(canonical_target "$screenshot")
  if [ -n "$summary" ]; then
    summary=$(canonical_target "$summary")
  fi

  local root attempt out app packaged_exe dmg
  root=$(mktemp -d "${RUNNER_TEMP%/}/alloto-installed-smoke-XXXXXX")
  attempt=$(find_attempt "$repo_root")
  out="$attempt/out"
  [ ! -L "$out" ] || fail "packaging output directory must not be a symlink: $out"
  [ -d "$out" ] || fail "packaging output directory is missing: $out"
  app="$out/Alloto.app"
  [ ! -L "$app" ] || fail "packaged app bundle must not be a symlink: $app"
  [ -d "$app" ] || fail "packaged app bundle is missing: $app"
  packaged_exe="$app/Contents/MacOS/alloto-desktop"
  require_regular_file "$packaged_exe" "packaged app executable"
  [ -x "$packaged_exe" ] || fail "packaged app executable is not executable: $packaged_exe"
  dmg=$(find_dmg "$out")

  local packaged_digest dmg_digest dmg_bytes
  packaged_digest=$(digest_file "$packaged_exe")
  dmg_digest=$(digest_file "$dmg")
  dmg_bytes=$(file_size "$dmg")
  echo "Packaging attempt: $attempt"
  echo "DMG: $dmg"
  echo "  bytes  $dmg_bytes"
  echo "  sha256 $dmg_digest"
  echo "Packaged executable sha256: $packaged_digest"

  local install_root home_root state_root tmp_root mount_point
  install_root="$root/Applications"
  home_root="$root/home"
  state_root="$root/app-state"
  tmp_root="$root/tmp"
  mount_point="$root/mnt"
  mkdir -m 700 "$install_root" "$home_root" "$tmp_root" "$mount_point"
  mkdir -p "$state_root/config" "$state_root/cache" "$state_root/data" "$state_root/state"
  MOUNT_POINT=$mount_point
  trap cleanup EXIT INT TERM HUP

  echo "Mounting the DMG read-only at $mount_point"
  "$HDIUTIL" attach -readonly -nobrowse -noautoopen -mountpoint "$mount_point" "$dmg" \
    >"$root/hdiutil-attach.log" 2>&1 ||
    { cat "$root/hdiutil-attach.log" >&2 || true; fail "hdiutil attach failed"; }
  MOUNTED=1

  local mounted_exe mounted_digest installed_app installed_exe installed_digest
  mounted_exe="$mount_point/Alloto.app/Contents/MacOS/alloto-desktop"
  require_regular_file "$mounted_exe" "DMG-mounted app executable"
  mounted_digest=$(digest_file "$mounted_exe")
  [ "$mounted_digest" = "$packaged_digest" ] ||
    fail "the DMG-mounted executable differs from the packaged app executable"
  echo "DMG-mounted executable sha256: $mounted_digest (matched)"

  installed_app="$install_root/Alloto.app"
  "$DITTO" "$mount_point/Alloto.app" "$installed_app" ||
    fail "could not copy Alloto.app into the isolated Applications root"
  "$HDIUTIL" detach "$mount_point" >/dev/null 2>&1 || fail "hdiutil detach failed after installation"
  MOUNTED=0

  installed_exe="$installed_app/Contents/MacOS/alloto-desktop"
  require_regular_file "$installed_exe" "installed app executable"
  installed_digest=$(digest_file "$installed_exe")
  [ "$installed_digest" = "$mounted_digest" ] ||
    fail "the installed executable differs from the DMG-mounted executable"
  local installed_path
  installed_path=$(require_within "$root" "$installed_exe" "installed executable")
  echo "Installed executable: $installed_path"
  echo "  sha256 $installed_digest (matched)"

  local architectures
  architectures=$("$XCRUN" lipo -archs "$installed_path" | tr -s '[:space:]' ' ' | sed 's/^ //; s/ $//')
  [ "$architectures" = "arm64" ] ||
    fail "installed executable must contain only the native arm64 slice, got '$architectures'"
  bash "$repo_root/scripts/check-macos-minimum.sh" "$installed_path" ||
    fail "installed executable did not pass the D0 macOS 12.0.0 minimum check"

  if [ "$mode" != "probe" ]; then
    run_installed_window "$repo_root" "$root" "$installed_path" "$installed_digest" \
      "$packaged_digest" "$mounted_digest" "$dmg" "$dmg_bytes" "$dmg_digest" \
      "$mode" "$screenshot_path" "$summary" "$fixture_port"
    echo "Run root retained for inspection: $root"
    return 0
  fi

  local marker out_log err_log
  marker="$root/probe-marker.txt"
  out_log="$root/probe.out.log"
  err_log="$root/probe.err.log"
  echo "Launching the installed copy with isolated HOME/XDG/TMPDIR roots"
  (
    exec env \
      HOME="$home_root" \
      CFFIXED_USER_HOME="$home_root" \
      TMPDIR="$tmp_root/" \
      XDG_CONFIG_HOME="$state_root/config" \
      XDG_CACHE_HOME="$state_root/cache" \
      XDG_DATA_HOME="$state_root/data" \
      XDG_STATE_HOME="$state_root/state" \
      "$installed_path" --probe-ready-file "$marker" --probe-hold-seconds 25
  ) >"$out_log" 2>"$err_log" &
  APP_PID=$!

  local observed
  observed=0
  for _ in $(seq 1 45); do
    if [ -f "$marker" ]; then
      observed=1
      break
    fi
    if ! kill -0 "$APP_PID" 2>/dev/null; then
      break
    fi
    sleep 1
  done
  if [ "$observed" -ne 1 ]; then
    echo "Installed app did not write the probe marker within 45 seconds" >&2
    cat "$marker" 2>/dev/null || true
    cat "$out_log" "$err_log" 2>/dev/null || true
    fail "probe marker was not observed from the installed executable"
  fi
  grep -qx 'frame_callback=observed' "$marker" || fail "probe marker does not record the frame callback"
  grep -qx 'os=macos' "$marker" || fail "probe marker does not record the macOS platform"
  grep -qx 'arch=aarch64' "$marker" || fail "probe marker does not record the arm64 architecture"
  kill -0 "$APP_PID" 2>/dev/null || fail "installed app exited after writing the probe marker"
  echo "Observed probe marker (installed process still running):"
  cat "$marker"

  local window_line window_id
  window_line=$(prove_window "$repo_root" "$APP_PID") ||
    fail "could not prove the installed app owns exactly one on-screen window"
  window_id=${window_line%% *}
  echo "Proven window: $window_line (owner pid $APP_PID)"

  sleep 3
  kill -0 "$APP_PID" 2>/dev/null || fail "installed app exited before the window capture"
  "$SCREENCAPTURE" -x "-l$window_id" "$screenshot_path" ||
    fail "screencapture failed for proven window $window_id"
  kill -0 "$APP_PID" 2>/dev/null || fail "installed app exited after the window capture"
  local captured_window_line
  captured_window_line=$(prove_window "$repo_root" "$APP_PID") ||
    fail "could not re-prove the window owner after capture"
  [ "$captured_window_line" = "$window_line" ] ||
    fail "the proven window changed identity or owner during capture; refusing the image"
  [ -s "$screenshot_path" ] || fail "screenshot is empty: $screenshot_path"
  "$validator_path" "$screenshot_path" || fail "screenshot did not pass the D0 PNG validator"
  local screenshot_bytes screenshot_digest marker_digest
  screenshot_bytes=$(file_size "$screenshot_path")
  screenshot_digest=$(digest_file "$screenshot_path")
  marker_digest=$(digest_file "$marker")
  echo "Screenshot: $screenshot_path"
  echo "  bytes  $screenshot_bytes"
  echo "  sha256 $screenshot_digest"

  if kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
  fi
  wait "$APP_PID" 2>/dev/null || true
  APP_PID=""

  if [ -n "$summary" ]; then
    write_summary "$summary" "macos-15" "$dmg" "$dmg_bytes" "$dmg_digest" "$packaged_digest" \
      "$mounted_digest" "$installed_path" "$installed_digest" "$root" "$marker_digest" \
      "$screenshot_path" "$screenshot_bytes" "$screenshot_digest" "$window_line"
  fi
  echo "ok    launched only the installed copy, observed the D0 probe, and validated the screenshot"
  echo "      no updater activation, signing, installer execution, upload, or publication happened"
  echo "Run root retained for inspection: $root"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi