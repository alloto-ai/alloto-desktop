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
#     --mode probe --validator target/debug/check-probe-screenshot \
#     --screenshot "$RUNNER_TEMP/alloto-installed-smoke.png" \
#     [--github-summary "$GITHUB_STEP_SUMMARY"]
#   bash scripts/release/smoke-installed-macos.sh --mode ordinary --screenshot PATH
#   bash scripts/release/smoke-installed-macos.sh --mode test-endpoint \
#     --test-endpoint-port 0 --screenshot PATH
#   bash scripts/release/smoke-installed-macos.sh --mode window-setup --screenshot PATH
#   bash scripts/release/smoke-installed-macos.sh --mode local-window-setup
#
# The `window-setup` mode additionally reuses the reviewed hosted OCR helper and
# the Tart-proven `macos-input.swift` click helper, starts the private #74
# loopback fixture, and proves the ordinary window's Continue / Set up / Undo
# flow from the synthetic settings bytes, the private backups,
# and the fixture's request record. Screenshots and OCR only locate controls
# there; they never carry the result.
#
# The `local-window-setup` mode is the manual, non-hosted acceptance lane for a
# person at the keyboard. It takes a checked-worktree executable built with the
# explicit `test-endpoint` feature, starts the same private #74 fixture on the
# fixed literal loopback port, seeds one owned synthetic root under the system
# temporary directory, and launches the ordinary window with
# `--manual-synthetic-home R`. The person copies the printed public fixture
# key and clicks Paste -> Continue -> Set up on Claude Code -> Set up on Codex
# -> Undo all (wait for the UI result) -> close the window
# normally. The script never touches the clipboard or closes the window on
# success; it waits for the authenticated Models request and the parsed managed
# fields, then rechecks the restored bytes and modes after the normal exit. It
# reads no real home, Keychain, preference store, or client file, and it refuses
# GitHub-hosted markers.
#
# The run root stays under RUNNER_TEMP for inspection; it contains the installed
# app, the isolated HOME/XDG/TMPDIR roots, and the probe logs. The screenshot is
# written to the path given by --screenshot (already outside the run root).

SHASUM=${SHASUM:-/usr/bin/shasum}
HDIUTIL=${HDIUTIL:-/usr/bin/hdiutil}
DITTO=${DITTO:-/usr/bin/ditto}
SCREENCAPTURE=${SCREENCAPTURE:-/usr/sbin/screencapture}
SIPS=${SIPS:-/usr/bin/sips}
STRINGS=${STRINGS:-/usr/bin/strings}
XCRUN=${XCRUN:-xcrun}
WINDOW_LOOKUP=${WINDOW_LOOKUP:-}
FOREGROUND_LOOKUP=${FOREGROUND_LOOKUP:-}
WINDOW_BOUNDS_LOOKUP=${WINDOW_BOUNDS_LOOKUP:-}
PBCOPY=${PBCOPY:-/usr/bin/pbcopy}
PYTHON=${PYTHON:-python3}
SANDBOX_EXEC=${SANDBOX_EXEC:-/usr/bin/sandbox-exec}
TEST_ENDPOINT_MARKER=ALLOTO_TEST_ENDPOINT_PORT
# The fixed literal loopback port the manual window accepts. It must equal
# `MANUAL_WINDOW_PORT` in crates/alloto-desktop/src/ui/ordinary.rs; the local
# lane reads that constant from the checked source before it starts the fixture.
LOCAL_WINDOW_PORT=47654
# Public synthetic input for this lane only, never a real credential.
LOCAL_WINDOW_PUBLIC_KEY=alloto-public-manual-window-fixture-not-a-credential
MANUAL_HOME_ARG=--manual-synthetic-home
# After Configure is proven, the user clicks Undo and closes the window; the
# lane waits this long for that normal exit before failing (cleanup only then).
LOCAL_EXIT_TIMEOUT=900
MOUNTED=0
APP_PID=""
MOUNT_POINT=""
FIXTURE_PID=""
# The reviewed hosted input and OCR helpers reused from the Settings lane. The
# click helper is the Tart-proven `macos-input.swift` (`click <x> <y>`); it posts
# at a global point and has no occlusion guard. Ownership, frontmost state, and
# bounds are re-proven around every click instead.
HOSTED_INPUT_HELPER=scripts/upgrade-tests/macos-overlay/macos-input.swift
OCR_HELPER=scripts/upgrade-tests/macos-overlay/macos-ocr-text.swift
WINDOW_BOUNDS_HELPER=scripts/upgrade-tests/macos-overlay/macos-window-bounds.swift

usage() {
  cat <<'USAGE'
Usage: bash scripts/release/smoke-installed-macos.sh \
         --mode probe --validator PATH --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode ordinary --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode test-endpoint --test-endpoint-port PORT --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode window-setup --screenshot PATH [--github-summary PATH]
       bash scripts/release/smoke-installed-macos.sh \
         --mode local-window-setup --manual-binary PATH

Mounts the single fresh macOS DMG attempt read-only, installs Alloto.app into a
throwaway root, launches the installed executable (never the build-tree binary)
with an isolated HOME, and records the digest chain. Refuses to run outside a
fresh GitHub-hosted arm64 macOS runner, except for `local-window-setup`.

Modes:
  probe     Existing D0 behaviour: launch with the probe marker flags and
            require the PNG validator to accept the marker row.
  ordinary  Launch the regular installed app with zero arguments; prove the
            foreground main window and capture it twice. The sandbox is
            configured to deny inbound and outbound network; live controls
            verify outbound IPv4 and IPv6 loopback connect denials.
  test-endpoint
            Launch an installed alloto-desktop/test-endpoint build with
            ALLOTO_TEST_ENDPOINT_PORT set to PORT. A valid port on this hosted
            runner selects the literal loopback route; invalid ports such as 0
            stay Disabled. Neither route attaches durable preferences or a
            credential store. This smoke still uses the deny-all network profile.
  window-setup
            Launch an installed alloto-desktop/test-endpoint build with a
            private #74 loopback fixture as the only reachable endpoint, then
            drive the ordinary window with the Tart-proven `macos-input.swift`
            click helper: Paste -> Continue -> Set up -> Undo. Window ownership, frontmost state, and
            bounds are re-proven around every click; there is no occlusion
            guard. It proves the fixture received the Models request for the
            synthetic key, that Claude Code was configured under a synthetic
            HOME with a private file and private backups, and that Undo restored
            the original bytes and mode. Screenshots and OCR only locate
            controls; the result rests on those file facts.
  local-window-setup
            The manual, non-hosted lane. Takes a checked-worktree executable
            built with the explicit test-endpoint feature, starts the private
            #74 fixture on the fixed 127.0.0.1:47654 port, seeds one owned
            private synthetic root (Claude settings, Codex config and auth,
            two discovery stubs), and launches the ordinary window with
            --manual-synthetic-home. It never touches the clipboard: it prints
            only the public fixture key for you to copy. The window refuses
            other pasted keys without retaining them and only uses the pinned
            fixture key. You click Paste -> Continue ->
            Set up on the Claude Code row, then on the Codex row -> wait for the check ->
            Undo all (wait for the UI Undo result) -> close
            the window normally. The script waits for the authenticated Models
            request, parses the managed files (Codex TOML with tomllib) with
            unrelated values preserved and mode 600, then after the normal
            exit rechecks the exact original bytes and modes and the restored
            (or originally absent) auth file. It requires Python 3.11+ for
            tomllib, refuses GitHub markers, and never touches the real home,
            Keychain, preferences, or client files.

Only the DMG variant a mode launches is accepted (the regular
Alloto_<version>_aarch64.dmg or Alloto_<version>_aarch64-test-endpoint.dmg), and
the installed executable that will launch must contain ALLOTO_TEST_ENDPOINT_PORT
for test-endpoint and must not contain it for probe or ordinary.

The test-only interaction/rendered-model/OCR trial remains pending. The strict
IPv4-only loopback boundary has not been demonstrated and is not relaxed, except
that window-setup allows outbound connects to the one literal loopback fixture
port and denies every other outbound and inbound connect.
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

# The DMG name states which build it contains. Accept only the variant the mode
# launches, so the regular and test-endpoint packages cannot be mixed up.
require_dmg_variant() {
  local mode=$1 dmg=$2 name expected
  name=$(basename "$dmg")
  if [ "$mode" = "test-endpoint" ] || [ "$mode" = "window-setup" ]; then
    expected="test-endpoint"
    case "$name" in
      Alloto_*_aarch64-test-endpoint.dmg) return 0 ;;
    esac
  else
    expected="regular"
    case "$name" in
      Alloto_*_aarch64.dmg) return 0 ;;
    esac
  fi
  echo "FAIL: --mode $mode requires the $expected aarch64 DMG variant, got: $name" >&2
  return 1
}

# Listing first avoids `strings | grep -q`: grep exiting on the first match can
# leave strings with SIGPIPE, which under pipefail turns a present marker into a
# passing check.
list_binary_strings() {
  local path=$1 listing=$2
  require_regular_file "$path" "installed executable" || return 1
  "$STRINGS" "$path" >"$listing" ||
    { echo "FAIL: could not list strings for $path" >&2; return 1; }
}

require_test_endpoint_marker() {
  local path=$1 listing=$2
  list_binary_strings "$path" "$listing" || return 1
  grep -qF "$TEST_ENDPOINT_MARKER" "$listing" ||
    { echo "FAIL: the installed executable lacks $TEST_ENDPOINT_MARKER: $path" >&2; return 1; }
  echo "ok    installed test-endpoint build contains the explicit seam variable"
}

require_no_test_endpoint_marker() {
  local path=$1 listing=$2
  list_binary_strings "$path" "$listing" || return 1
  if grep -qF "$TEST_ENDPOINT_MARKER" "$listing"; then
    echo "FAIL: the installed executable unexpectedly contains $TEST_ENDPOINT_MARKER: $path" >&2
    return 1
  fi
  echo "ok    installed regular build has no $TEST_ENDPOINT_MARKER"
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
  if [ -n "$FIXTURE_PID" ] && kill -0 "$FIXTURE_PID" 2>/dev/null; then
    kill "$FIXTURE_PID" 2>/dev/null || true
    wait "$FIXTURE_PID" 2>/dev/null || true
  fi
  if [ -n "$APP_PID" ] && kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
  if [ "$MOUNTED" -eq 1 ] && [ -n "$MOUNT_POINT" ]; then
    "$HDIUTIL" detach "$MOUNT_POINT" >/dev/null 2>&1 ||
      "$HDIUTIL" detach -force "$MOUNT_POINT" >/dev/null 2>&1 || true
  fi
}

# Configure network denial without exceptions; file and window operations keep
# the default policy so the app can read its bundle and paint.
write_network_sandbox() {
  local profile=$1
  {
    echo '(version 1)'
    echo '(allow default)'
    echo '(deny network-outbound)'
    echo '(deny network-inbound)'
  } >"$profile"
}

require_sandbox() {
  [ -x "$SANDBOX_EXEC" ] ||
    { echo "FAIL: the OS egress proof requires sandbox-exec: $SANDBOX_EXEC" >&2; return 1; }
  "$SANDBOX_EXEC" -p '(version 1)(allow default)' /usr/bin/true >/dev/null 2>&1 ||
    { echo "FAIL: sandbox-exec cannot run a trivial profile" >&2; return 1; }
}

# Run the same connect probe against the same live listeners outside, inside,
# and again outside the launch profile. Only the socket connect's errno counts.
prove_sandbox_denies_all_loopback() {
  local root=$1 profile=$2
  "$PYTHON" -I -B - "$SANDBOX_EXEC" "$profile" 2>"$root/network-control.err.log" <<'PY'
import re
import socket
import subprocess
import sys

probe = """
import errno
import socket
import sys

for label, family, host, port in (
    ('IPv4', socket.AF_INET, '127.0.0.1', sys.argv[1]),
    ('IPv6', socket.AF_INET6, '::1', sys.argv[2]),
):
    with socket.socket(family, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        target = (host, int(port))
        try:
            conn.connect(target)
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
            print(f'{label}={errno.errorcode[exc.errno]}')
        else:
            print(f'{label}=connected')
"""

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as v4, \
     socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as v6:
    v4.bind(('127.0.0.1', 0))
    v6.bind(('::1', 0))
    v4.listen(2)
    v6.listen(2)
    command = [sys.executable, '-I', '-B', '-c', probe,
               str(v4.getsockname()[1]), str(v6.getsockname()[1])]
    reachable = b'IPv4=connected\nIPv6=connected\n'
    if subprocess.check_output(command, timeout=10) != reachable:
        sys.exit('unsandboxed controls were not reachable before the denial check')
    observed = subprocess.check_output([sys.argv[1], '-f', sys.argv[2], *command], timeout=10)
    if not re.fullmatch(rb'IPv4=(EPERM|EACCES)\nIPv6=(EPERM|EACCES)\n', observed):
        sys.exit('did not observe both permission-denied connect results')
    if subprocess.check_output(command, timeout=10) != reachable:
        sys.exit('unsandboxed controls were not reachable after the denial check')
    print(' '.join(observed.decode('ascii').splitlines()))
PY
}

# The window-setup launch may reach exactly one endpoint: outbound TCP to the
# private #74 fixture's one literal loopback port. Inbound, every other port,
# UDP, and every IPv6 outbound connect stay denied. The launch also denies
# reading or writing the runner's real client and Alloto roots. SBPL cannot name
# an IPv4 literal host, so the single-port allow is `localhost:PORT` and the
# separate IPv6 deny narrows it to IPv4; the live controls prove the result.
write_loopback_sandbox() {
  local profile=$1 port=$2 real_home=$3
  local -a deny_roots=()
  local path canonical index
  real_home=$(canonical_dir "$real_home") || return 1
  for path in "$real_home/.claude" "$real_home/.codex" \
    "$real_home/Library/Application Support/Alloto"; do
    deny_roots+=("$path")
  done
  for path in "$real_home/Library/Application Support/Claude"*; do
    [ -e "$path" ] || continue
    deny_roots+=("$path")
  done
  for index in "${!deny_roots[@]}"; do
    path=${deny_roots[$index]}
    case "$path" in
      *'"'* | *$'\n'*)
        echo "FAIL: a confinement path cannot be written into the profile: $path" >&2
        return 1
        ;;
    esac
    if [ -e "$path" ]; then
      canonical=$("$PYTHON" -I -B -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$path") ||
        return 1
      deny_roots[$index]=$canonical
    fi
  done
  {
    echo '(version 1)'
    echo '(allow default)'
    echo '(deny network-inbound)'
    echo '(deny network-outbound)'
    echo "(allow network-outbound (remote tcp \"localhost:$port\"))"
    echo '(deny network-outbound (socket-domain AF_INET6))'
    printf '(deny file-read*'
    for path in "${deny_roots[@]}"; do printf ' (subpath "%s")' "$path"; done
    printf ')\n'
    printf '(deny file-write*'
    for path in "${deny_roots[@]}"; do printf ' (subpath "%s")' "$path"; done
    printf ')\n'
  } >"$profile"
}

# Prove the bounded profile with live controls: the IPv4 fixture port and a
# wrong localhost port are both reachable and a same-port IPv6 control and UDP
# are both reachable outside, so a denial inside can never be mistaken for an
# absent listener.
prove_sandbox_allows_only_fixture_loopback() {
  local root=$1 profile=$2 port=$3
  "$PYTHON" -I -B - "$SANDBOX_EXEC" "$profile" "$port" 2>"$root/loopback-control.err.log" <<'PY'
import re
import socket
import subprocess
import sys

probe = """
import errno
import socket
import sys

fixture = int(sys.argv[1])
wrong = int(sys.argv[2])
for label, family, kind, host, port in (
    ('fixture4', socket.AF_INET, socket.SOCK_STREAM, '127.0.0.1', fixture),
    ('sameport6', socket.AF_INET6, socket.SOCK_STREAM, '::1', fixture),
    ('wrongport4', socket.AF_INET, socket.SOCK_STREAM, '127.0.0.1', wrong),
):
    with socket.socket(family, kind) as conn:
        conn.settimeout(2)
        try:
            conn.connect((host, port))
        except OSError as exc:
            if exc.errno not in (errno.EPERM, errno.EACCES):
                raise
            print(f'{label}={errno.errorcode[exc.errno]}')
        else:
            print(f'{label}=connected')
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dgram:
    try:
        dgram.sendto(b'alloto-loopback-control', ('127.0.0.1', fixture))
    except OSError as exc:
        if exc.errno not in (errno.EPERM, errno.EACCES):
            raise
        print(f'udp4={errno.errorcode[exc.errno]}')
    else:
        print('udp4=sent')
"""

fixture_port = int(sys.argv[3])
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as wrong, \
     socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as same6, \
     socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    wrong.bind(('127.0.0.1', 0))
    wrong.listen(2)
    try:
        udp.bind(('127.0.0.1', fixture_port))
    except OSError as exc:
        sys.exit(f'the UDP control could not share the fixture port: {exc}')
    try:
        same6.bind(('::1', fixture_port))
    except OSError as exc:
        sys.exit(f'the same-port IPv6 control could not bind: {exc}')
    same6.listen(2)
    wrong_port = int(wrong.getsockname()[1])
    if wrong_port == fixture_port:
        sys.exit('the wrong-port control reused the fixture port')
    command = [sys.executable, '-I', '-B', '-c', probe, str(fixture_port), str(wrong_port)]
    reachable = b'fixture4=connected\nsameport6=connected\nwrongport4=connected\nudp4=sent\n'
    if subprocess.check_output(command, timeout=10) != reachable:
        sys.exit('the unsandboxed loopback controls were not reachable before the check')
    observed = subprocess.check_output(
        [sys.argv[1], '-f', sys.argv[2], *command], timeout=10)
    if not re.fullmatch(
            rb'fixture4=connected\nsameport6=(EPERM|EACCES)\n'
            rb'wrongport4=(EPERM|EACCES)\nudp4=(EPERM|EACCES)\n', observed):
        sys.exit('the launch profile did not allow only outbound TCP to the IPv4 loopback fixture port')
    if subprocess.check_output(command, timeout=10) != reachable:
        sys.exit('the unsandboxed loopback controls were not reachable after the check')
    print(' '.join(observed.decode('ascii').splitlines()))
PY
}

# Prove the actual launch profile cannot read an existing real client/Alloto
# root (a denial, never mistaken for an absent path), and prove the exact
# deny-write rule form on a canary under the owned root. Real roots are never
# written; the workflow's pre/post hash is the write evidence for them.
prove_real_root_confinement() {
  local root=$1 profile=$2 real_home=$3
  "$PYTHON" -I -B - "$SANDBOX_EXEC" "$profile" "$real_home" "$root/confinement-canary" \
    2>"$root/confinement.err.log" <<'PY'
import errno
import glob
import os
import subprocess
import sys

sandbox, profile, real_home, canary = sys.argv[1:5]
roots = [
    os.path.join(real_home, '.claude'),
    os.path.join(real_home, '.codex'),
    os.path.join(real_home, 'Library', 'Application Support', 'Alloto'),
]
roots += glob.glob(os.path.join(real_home, 'Library', 'Application Support', 'Claude*'))
existing = [path for path in roots if os.path.exists(path)]
read_probe = """
import os
import sys

for path in sys.argv[1:]:
    try:
        os.stat(path)
    except PermissionError:
        print('denied')
    except FileNotFoundError:
        print('absent')
    else:
        print('allowed')
"""
if existing:
    completed = subprocess.run(
        [sandbox, '-f', profile, sys.executable, '-I', '-B', '-c', read_probe, *existing],
        capture_output=True, text=True, timeout=10)
    if completed.returncode != 0:
        sys.exit(f'the real-root read confinement probe failed: {completed.stderr.strip()[-200:]}')
    results = completed.stdout.split()
    if len(results) != len(existing) or 'allowed' in results or 'absent' in results:
        sys.exit('an existing real client/Alloto root is readable inside the launch profile')

os.makedirs(os.path.dirname(canary), mode=0o700, exist_ok=True)
canary_directory = os.path.realpath(canary + ".dir")
os.makedirs(canary_directory, mode=0o700, exist_ok=True)
os.chmod(canary_directory, 0o700)
canary_file = os.path.join(canary_directory, "probe")
canary_profile = canary + '.sb'
with open(canary_profile, 'w', encoding='utf-8') as stream:
    stream.write('(version 1)\n(allow default)\n')
    stream.write(f'(deny file-write* (subpath "{canary_directory}"))\n')
write_probe = """
import os
import sys

os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
print('allowed')
"""
completed = subprocess.run(
    [sandbox, '-f', canary_profile, sys.executable, '-I', '-B', '-c', write_probe, canary_file],
    capture_output=True, text=True, timeout=10)
if completed.returncode == 0 or 'allowed' in completed.stdout:
    try:
        os.unlink(canary_file)
    except FileNotFoundError:
        pass
    sys.exit('the deny file-write* rule did not deny the owned canary')
os.unlink(canary_profile)
os.rmdir(canary_directory)
print(f'real_roots={len(existing)} all_read_denied; write_rule=denied')
PY
}

lookup_foreground() {
  local repo_root=$1 pid=$2
  if [ -n "$FOREGROUND_LOOKUP" ]; then
    "$FOREGROUND_LOOKUP" "$pid"
  else
    "$XCRUN" swift "$repo_root/scripts/release/macos-window-foreground.swift" "$pid"
  fi
}

# Prove the exact PID owns one on-screen layer-0 main window and is the
# frontmost application. The helper does not use accessibility or screen
# recording, and the shell re-checks every field it prints.
prove_foreground_window() {
  local repo_root=$1 pid=$2 line window_id owner width height foreground extra
  line=$(lookup_foreground "$repo_root" "$pid") || return 1
  [ "$(printf '%s\n' "$line" | wc -l | tr -d ' ')" -eq 1 ] ||
    { echo "FAIL: foreground window lookup must print exactly one line" >&2; return 1; }
  read -r window_id owner width height foreground extra <<EOF
$line
EOF
  [ -z "$extra" ] ||
    { echo "FAIL: foreground lookup must print '<id> <owner> <width> <height> foreground=true': '$line'" >&2; return 1; }
  case "$window_id$owner$width$height" in
    '' | *[!0-9]*) echo "FAIL: foreground lookup returned non-numeric fields: '$line'" >&2; return 1 ;;
  esac
  [ "$window_id" -gt 0 ] && [ "$owner" -eq "$pid" ] && [ "$width" -gt 0 ] && [ "$height" -gt 0 ] ||
    { echo "FAIL: foreground lookup did not prove the installed PID's window: '$line'" >&2; return 1; }
  [ "$foreground" = "foreground=true" ] ||
    { echo "FAIL: the installed PID is not the frontmost application: '$line'" >&2; return 1; }
  printf '%s %s %s %s foreground=true\n' "$window_id" "$owner" "$width" "$height"
}

wait_for_foreground_window() {
  local repo_root=$1 pid=$2 seconds=$3 i line
  for ((i = 0; i < seconds; i++)); do
    if line=$(prove_foreground_window "$repo_root" "$pid" 2>/dev/null); then
      printf '%s\n' "$line"
      return 0
    fi
    kill -0 "$pid" 2>/dev/null || return 1
    sleep 1
  done
  return 1
}

check_ordinary_capture_binding() {
  local repo_root=$1 pid=$2 installed_path=$3 installed_digest=$4 expected_window=$5
  local actual_digest actual_window
  kill -0 "$pid" 2>/dev/null || return 1
  actual_digest=$(digest_file "$installed_path") || return 1
  [ "$actual_digest" = "$installed_digest" ] || return 1
  actual_window=$(prove_foreground_window "$repo_root" "$pid") || return 1
  [ "$actual_window" = "$expected_window" ]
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

# The only hosted non-probe launch. It always uses the installed copy, zero
# arguments, an isolated HOME, and the network deny profile. Two window-only
# captures are each surrounded by installed-digest/foreground proofs. The
# test-endpoint variant adds only ALLOTO_TEST_ENDPOINT_PORT to the environment.
run_ordinary_window() {
  local repo_root=$1 root=$2 installed_path=$3 installed_digest=$4
  local packaged_digest=$5 mounted_digest=$6 dmg=$7 dmg_bytes=$8 dmg_digest=$9
  local screenshot_path=${10} summary=${11}
  local variant=${12:-regular} endpoint_port=${13:-}
  local home_root="$root/home" state_root="$root/app-state" tmp_root="$root/tmp"
  local out_log="$root/app.out.log" err_log="$root/app.err.log"
  local profile="$root/deny-network.sb"
  local after_screenshot="$root/after-window.png"
  local fg_before network_observed
  local screenshot_bytes after_bytes screenshot_digest after_digest dimensions1 dimensions2
  local -a launch_env=(
    "HOME=$home_root"
    "CFFIXED_USER_HOME=$home_root"
    "TMPDIR=$tmp_root/"
    "XDG_CONFIG_HOME=$state_root/config"
    "XDG_CACHE_HOME=$state_root/cache"
    "XDG_DATA_HOME=$state_root/data"
    "XDG_STATE_HOME=$state_root/state"
  )
  if [ -n "$endpoint_port" ]; then
    launch_env+=("ALLOTO_TEST_ENDPOINT_PORT=$endpoint_port")
  fi

  require_sandbox || fail "the OS egress proof is unavailable"
  write_network_sandbox "$profile"
  network_observed=$(prove_sandbox_denies_all_loopback "$root" "$profile") ||
    fail "the regular-deny sandbox control failed; see $root/network-control.err.log (not printed); no installed launch is claimed"
  echo "Observed outbound loopback connect denials: $network_observed (same controls reachable without sandbox before and after)"
  [ "$(digest_file "$installed_path")" = "$installed_digest" ] ||
    fail "the installed executable digest changed before launch"

  echo "Launching the installed $variant copy with zero arguments under isolated HOME roots and the network deny profile"
  (
    exec env "${launch_env[@]}" "$SANDBOX_EXEC" -f "$profile" "$installed_path"
  ) >"$out_log" 2>"$err_log" &
  APP_PID=$!

  fg_before=$(wait_for_foreground_window "$repo_root" "$APP_PID" 45) ||
    fail "could not prove the installed app's main window is frontmost; diagnostics remain in $out_log and $err_log (not printed)"
  echo "Proven foreground main window: $fg_before"

  check_ordinary_capture_binding "$repo_root" "$APP_PID" "$installed_path" "$installed_digest" "$fg_before" ||
    fail "could not re-prove the installed digest and foreground window before capture 1"
  "$SCREENCAPTURE" -x "-l${fg_before%% *}" "$screenshot_path" ||
    fail "screencapture failed for the proven foreground window"
  check_ordinary_capture_binding "$repo_root" "$APP_PID" "$installed_path" "$installed_digest" "$fg_before" ||
    fail "could not re-prove the installed digest and foreground window after capture 1"

  sleep 1
  check_ordinary_capture_binding "$repo_root" "$APP_PID" "$installed_path" "$installed_digest" "$fg_before" ||
    fail "could not re-prove the installed digest and foreground window before capture 2"
  "$SCREENCAPTURE" -x "-l${fg_before%% *}" "$after_screenshot" ||
    fail "second screencapture failed for the proven foreground window"
  check_ordinary_capture_binding "$repo_root" "$APP_PID" "$installed_path" "$installed_digest" "$fg_before" ||
    fail "could not re-prove the installed digest and foreground window after capture 2"

  kill -0 "$APP_PID" 2>/dev/null || fail "the installed app exited before the captures completed"
  dimensions1=$(require_png_dimensions "$screenshot_path") ||
    fail "capture 1 is not a readable nonempty PNG"
  dimensions2=$(require_png_dimensions "$after_screenshot") ||
    fail "capture 2 is not a readable nonempty PNG"
  screenshot_bytes=$(file_size "$screenshot_path")
  after_bytes=$(file_size "$after_screenshot")
  screenshot_digest=$(digest_file "$screenshot_path")
  after_digest=$(digest_file "$after_screenshot")
  echo "Capture 1: $screenshot_path ($dimensions1, $screenshot_bytes bytes) sha256 $screenshot_digest"
  echo "Capture 2: $after_screenshot ($dimensions2, $after_bytes bytes) sha256 $after_digest"

  if kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID" 2>/dev/null || true
  fi
  wait "$APP_PID" 2>/dev/null || true
  APP_PID=""

  if [ -n "$summary" ]; then
    {
      echo "### Installed ordinary-window smoke: $variant"
      echo ""
      if [ "$variant" = "test-endpoint" ]; then
        echo "Variant: installed alloto-desktop/test-endpoint package, zero arguments, ALLOTO_TEST_ENDPOINT_PORT=$endpoint_port, no synthetic input."
        echo "Only a valid nonzero port with all hosted runner markers selects the literal 127.0.0.1 loopback route; otherwise the route stays Disabled. Neither route attaches durable preferences or a credential store. No user action was taken, so no model request was expected; the deny-all profile would refuse any such request."
      else
        echo "Variant: regular installed package, zero arguments, no endpoint override, no synthetic input."
        echo "Fresh GitHub-hosted ARM64 runner: no user personal configs or credentials are provisioned. The regular app may read runner-local preferences, and its default remember-Key path may noninteractively query the runner-local Keychain."
      fi
      echo "Configured launch profile: deny network-inbound and network-outbound without exceptions."
      echo "Observed with that profile: outbound loopback TCP connect denials (\`$network_observed\`); the same IPv4 and IPv6 listeners were reachable without the profile both before and after. Inbound and non-loopback traffic were not measured."
      echo ""
      echo "- package DMG: \`$(basename "$dmg")\`"
      echo "- DMG bytes: $dmg_bytes"
      echo "- DMG sha256: \`$dmg_digest\`"
      echo "- packaged app executable sha256: \`$packaged_digest\`"
      echo "- DMG-mounted executable sha256: \`$mounted_digest\`"
      echo "- installed app executable: \`$installed_path\`"
      echo "- installed executable sha256: \`$installed_digest\`; matched before launch and before and after each capture"
      echo "- foreground main window: \`$fg_before\`; same PID and window re-proven before and after each capture"
      echo "- capture 1: \`$(basename "$screenshot_path")\`, $dimensions1, $screenshot_bytes bytes, sha256 \`$screenshot_digest\` (retained on the disposable runner; not uploaded)"
      echo "- capture 2: \`$(basename "$after_screenshot")\`, $dimensions2, $after_bytes bytes, sha256 \`$after_digest\` (retained on the disposable runner; not uploaded)"
      echo "- capture scope: the proven foreground PID-owned window only; no full-desktop capture"
      echo "- installed-app minimum OS check: PASS (exactly macOS 12.0.0)"
      echo "- launch path: installed copy only; the build-tree app was never launched"
      echo ""
      echo "#### Explicitly not claimed"
      echo ""
      echo "- the test-only interaction/rendered-model/OCR trial remains pending; the strict IPv4-only loopback boundary has not been demonstrated and is not relaxed"
      echo "- no synthetic GPUI input, rendered-model observation, OCR, native keyboard/mouse, or accessibility proof is claimed"
      echo "- no updater staging, promotion, activation, two-version upgrade, or rollback"
      echo "- no signing, notarization, Gatekeeper/quarantine trial, image upload, log upload, installer upload, or publication"
      echo "- Windows installation/launch remains unproven"
      echo ""
    } >>"$summary"
  fi

  echo "ok    launched only the installed $variant copy with zero arguments, proved the frontmost PID-owned main window, and captured it twice"
  echo "      no upload, publication, updater activation, or synthetic input was performed"
}

lookup_window_bounds() {
  local repo_root=$1 pid=$2
  if [ -n "$WINDOW_BOUNDS_LOOKUP" ]; then
    "$WINDOW_BOUNDS_LOOKUP" "$pid"
  else
    "$XCRUN" swift "$repo_root/$WINDOW_BOUNDS_HELPER" "$pid"
  fi
}

# Prove the captured window's global bounds belong to the tracked PID/window.
# The click helper posts at a bare global point, so this check and the
# per-click foreground proof are what reject an already wrong or ambiguous
# record before any capture.
prove_window_bounds() {
  local repo_root=$1 pid=$2 window_id=$3 line
  line=$(lookup_window_bounds "$repo_root" "$pid") || return 1
  "$PYTHON" -I -B -c '
import json
import math
import sys

try:
    value = json.loads(sys.argv[1])
    x = float(value["x"])
    y = float(value["y"])
    width = float(value["width"])
    height = float(value["height"])
    number = int(value["number"])
    owner = int(value["pid"])
except (ValueError, KeyError, TypeError) as error:
    sys.exit(f"window bounds are not a complete JSON record: {error}")
if not all(math.isfinite(item) for item in (x, y, width, height)) or width <= 0 or height <= 0:
    sys.exit("window bounds are not finite and positive")
if owner != int(sys.argv[2]) or number != int(sys.argv[3]):
    sys.exit("window bounds do not belong to the tracked PID and window")
print(x, y, width, height)
' "$line" "$pid" "$window_id"
}

# Start the private #74 loopback fixture. It binds only 127.0.0.1 on an
# ephemeral port unless pinned by the caller, publishes its fixed synthetic key/model to a private file,
# and writes input-free request evidence when asked to stop. The key is never
# printed and never reaches the application's environment or argv.
start_loopback_fixture() {
  local repo_root=$1 root=$2 port=${3:-0} lane=${4:-hosted}
  local config="$root/loopback-fixture.json" evidence="$root/loopback-evidence.json"
  local stop="$root/loopback-stop"
  : >"$evidence"
  "$PYTHON" -I -B - "$repo_root" "$config" "$evidence" "$stop" "$port" "$lane" <<'PY' &
import json
import os
import signal
import socketserver
import sys
import time

repo, config_path, evidence_path, stop_path, port, lane = sys.argv[1:7]
sys.path.insert(0, os.path.join(repo, "scripts", "client-verification"))
from loopback_server import LoopbackServer, ManualWindowServer


class FixtureServer(LoopbackServer):
    """The #74 fixture without `HTTPServer`'s reverse-DNS lookup on bind.

    `http.server.HTTPServer.server_bind` resolves the bound address with
    `socket.getfqdn`. On the hosted runner that lookup blocked for about 35 s
    (the only hosted check that binds this fixture took 35.6 s there against
    0.3 s locally), longer than the readiness budget below: the fixture stayed
    alive and silent, so the lane failed before any launch. The server name is
    diagnostic only here and is never part of the evidence, so it is taken from
    the bound address instead of the resolver.
    """

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


server = (ManualWindowServer if lane == "manual" else FixtureServer)(int(port)).start()
finished = False


def dump_evidence():
    safe = [
        {key: item.get(key) for key in
         ("method", "path", "authenticated", "model", "status", "rejected")}
        for item in list(server.evidence)
    ]
    temporary = evidence_path + ".tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump({"loopback_only": True, "requests": safe}, stream)
    os.replace(temporary, evidence_path)


def finish(*_args):
    global finished
    if finished:
        raise SystemExit(0)
    finished = True
    dump_evidence()
    server.stop()
    raise SystemExit(0)


descriptor = os.open(config_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
    json.dump(server.fixture_config(), stream)
signal.signal(signal.SIGTERM, finish)
signal.signal(signal.SIGINT, finish)
while not os.path.exists(stop_path):
    dump_evidence()
    time.sleep(0.1)
finish()
PY
  FIXTURE_PID=$!
  local _
  for _ in $(seq 1 100); do
    [ -s "$config" ] && return 0
    kill -0 "$FIXTURE_PID" 2>/dev/null || break
    sleep 0.1
  done
  echo "FAIL: the loopback fixture did not publish its private configuration" >&2
  return 1
}

stop_loopback_fixture() {
  local root=$1 _
  [ -n "$FIXTURE_PID" ] || return 0
  : >"$root/loopback-stop"
  for _ in $(seq 1 100); do
    [ -s "$root/loopback-evidence.json" ] && break
    sleep 0.1
  done
  wait "$FIXTURE_PID" 2>/dev/null || true
  FIXTURE_PID=""
}

read_fixture_field() {
  local config=$1 field=$2
  "$PYTHON" -I -B -c '
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        value = json.load(stream)[sys.argv[2]]
except (OSError, ValueError, KeyError, TypeError) as error:
    sys.exit(f"loopback fixture field {sys.argv[2]} is unavailable: {error}")
if not isinstance(value, (str, int)):
    sys.exit(f"loopback fixture field {sys.argv[2]} is not a scalar")
print(value)
' "$config" "$field"
}

# Count the fixture's redacted evidence rows without printing any request.
read_fixture_evidence_count() {
  local evidence=$1
  "$PYTHON" -I -B -c '
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        document = json.load(stream)
    requests = document.get("requests")
except (OSError, ValueError):
    requests = None
print(len(requests) if isinstance(requests, list) else 0)
' "$evidence"
}

# Synthetic HOME only: one private Claude Code settings file with unrelated
# keys, a private Alloto state root, and a stub `claude` command so discovery
# has install evidence without touching the runner's real home. The stub must be
# inside HOME: the app ignores PATH folders outside HOME and the system prefixes.
seed_claude_fixture() {
  local home=$1 stub_bin=$2 originals=$3 settings="$1/.claude/settings.json"
  mkdir -p "$home/.claude" "$stub_bin" || return 1
  chmod 700 "$home" "$home/.claude" "$stub_bin" || return 1
  printf '%s\n' '{"env":{"KEEP":"original"},"permissions":{"allow":["Read"]}}' >"$settings" || return 1
  chmod 600 "$settings" || return 1
  cp "$settings" "$originals" || return 1
  chmod 600 "$originals" || return 1
  printf '%s\n' '#!/bin/sh' 'exit 0' >"$stub_bin/claude" || return 1
  chmod 755 "$stub_bin/claude" || return 1
}

# Drive the installed ordinary window through the Tart-proven `macos-input.swift`
# click helper. Screenshots and Vision OCR only locate a control's centre; the
# exact PID/window/bounds are re-proven as frontmost immediately before and
# after each posted click (no occlusion guard), and the pass evidence is the
# fixture's request record (which gates Continue) plus the settings-file bytes
# and modes. The tool paths are explicit arguments, never inherited env.
window_actions() {
  local stage=$1 repo_root=$2 pid=$3 window_id=$4 bx=$5 by=$6 bw=$7 bh=$8
  local settings=$9 originals=${10} root=${11} model=${12} origin=${13}
  local evidence=${14} screencapture=${15} xcrun=${16} foreground=${17}
  "$PYTHON" -I -B - "$stage" "$repo_root" "$pid" "$window_id" "$bx" "$by" "$bw" "$bh" \
    "$settings" "$originals" "$root" "$model" "$origin" "$evidence" \
    "$screencapture" "$xcrun" "$foreground" \
    "$repo_root/scripts/release/macos-window-foreground.swift" \
    "$repo_root/$HOSTED_INPUT_HELPER" "$repo_root/$OCR_HELPER" <<'PY'
import hashlib
import json
import os
import struct
import subprocess
import sys
import time

(stage, repo, pid, window_id, bx, by, bw, bh, settings_path, originals_path,
 root, model, origin, evidence_path, SCREENCAPTURE, XCRUN,
 FOREGROUND_LOOKUP, foreground_helper,
 input_helper, ocr_helper) = sys.argv[1:21]
WAIT_SECONDS = 90
PASTE = ["Paste", "粘贴"]
CONTINUE = ["Continue", "继续"]
SET_UP = ["Set up", "替换"]
UNDO = ["Undo", "撤销"]


def normalized(text):
    return " ".join(str(text).split()).casefold()


def run(command, timeout=120):
    completed = subprocess.run(command, capture_output=True, timeout=timeout)
    if completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", "replace").strip()[-300:]
        raise SystemExit(f"{command[0]} failed (exit {completed.returncode}): {detail}")
    return completed.stdout


def png_size(path):
    with open(path, "rb") as stream:
        header = stream.read(24)
    if len(header) != 24 or header[:8] != b"\x89PNG\r\n\x1a\n":
        raise SystemExit("the window capture is not a PNG")
    width, height = struct.unpack(">II", header[16:24])
    if width <= 0 or height <= 0:
        raise SystemExit("the window capture has no positive size")
    return width, height


sequence = 0
clicks = []
screens = []


def capture(tag):
    global sequence
    sequence += 1
    path = os.path.join(root, f"action-{stage}-{sequence:02d}-{tag}.png")
    run([SCREENCAPTURE, "-x", "-o", f"-l{window_id}", path])
    width, height = png_size(path)
    scale_x = width / float(bw)
    scale_y = height / float(bh)
    if (scale_x < 1.0 or abs(scale_x - scale_y) > 0.01
            or abs(scale_x - round(scale_x)) > 0.02):
        raise SystemExit(
            "the window capture is not the exact proven bounds without a shadow")
    entries = json.loads(run([XCRUN, "swift", ocr_helper, path]))
    if not isinstance(entries, list):
        raise SystemExit("the OCR helper did not return a list")
    with open(path, "rb") as stream:
        digest = hashlib.sha256(stream.read()).hexdigest()
    screens.append({"tag": tag, "sha256": digest, "width": width, "height": height,
                    "entries": len(entries)})
    return {"path": path, "width": width, "height": height, "entries": entries}


def find(page, labels):
    wanted = [normalized(label) for label in labels]
    for entry in page["entries"]:
        if normalized(entry.get("text", "")) in wanted:
            return entry
    return None


def fixture_recorded_models():
    try:
        with open(evidence_path, encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return False
    if not isinstance(document, dict):
        return False
    requests = document.get("requests")
    if document.get("loopback_only") is not True or not isinstance(requests, list):
        return False
    return any(
        isinstance(request, dict) and request.get("authenticated") is True
        and (request.get("method"), request.get("path"), request.get("status"),
             request.get("model"), request.get("rejected", False)) == ("GET", "/v1/models", 200, model, None)
        for request in requests
    )


def assert_frontmost_bounds(where):
    command = [FOREGROUND_LOOKUP] if FOREGROUND_LOOKUP else [
        XCRUN, "swift", foreground_helper]
    fields = run(command + [pid]).decode("utf-8", "replace").split()
    if len(fields) != 5 or fields[4] != "foreground=true":
        raise SystemExit(f"the proven window is not frontmost {where}: {fields}")
    try:
        number, owner, width, height = (int(field) for field in fields[:4])
    except ValueError:
        raise SystemExit(f"the foreground lookup {where} is not numeric: {fields}")
    if number != int(window_id) or owner != int(pid):
        raise SystemExit(
            f"the foreground window {where} is not the proven PID/window: {fields}")
    if abs(width - float(bw)) > 0.5 or abs(height - float(bh)) > 0.5:
        raise SystemExit(
            f"the foreground window bounds changed {where}: {fields}")


def click(page, entry, label):
    scale_x = float(bw) / page["width"]
    scale_y = float(bh) / page["height"]
    point_x = float(bx) + (float(entry["x"]) + float(entry["width"]) / 2.0) * scale_x
    point_y = float(by) + (float(entry["y"]) + float(entry["height"]) / 2.0) * scale_y
    if not (float(bx) <= point_x <= float(bx) + float(bw)
            and float(by) <= point_y <= float(by) + float(bh)):
        raise SystemExit(f"the {label} point is outside the proven window bounds")
    assert_frontmost_bounds(f"before the {label} click")
    run([XCRUN, "swift", input_helper, "click",
         f"{point_x:.3f}", f"{point_y:.3f}"])
    assert_frontmost_bounds(f"after the {label} click")
    clicks.append({"label": label, "point": [round(point_x, 1), round(point_y, 1)]})
    return {"label": label, "point": [round(point_x, 1), round(point_y, 1)]}


def observed(page):
    return [entry.get("text", "") for entry in page["entries"]][:40]


def wait_for(predicate, what):
    deadline = time.time() + WAIT_SECONDS
    last = None
    while time.time() < deadline:
        last = capture(f"wait-{len(screens)}")
        if predicate(last):
            return last
        time.sleep(1.0)
    raise SystemExit(f"{what} was not visible or did not settle; observed {observed(last)}")


def read_bytes(path):
    with open(path, "rb") as stream:
        return stream.read()


def settings_bytes():
    try:
        return read_bytes(settings_path)
    except FileNotFoundError:
        return None


def write_evidence(ok, error=None):
    payload = {"stage": stage, "ok": ok, "clicks": clicks,
               "screens": [{key: value for key, value in screen.items() if key != "entries"}
                           for screen in screens]}
    if error:
        payload["error"] = error
    path = os.path.join(root, f"window-actions-{stage}.json")
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
        json.dump(payload, stream, sort_keys=True)


original = read_bytes(originals_path)

if stage == "configure":
    page = capture("start")
    paste = find(page, PASTE)
    if paste is None:
        raise SystemExit(f"the Paste control is not visible; observed {observed(page)}")
    click(page, paste, "paste")
    time.sleep(1.0)
    page = capture("after-paste")
    proceed = find(page, CONTINUE)
    if proceed is None:
        raise SystemExit(f"the Continue control is not visible; observed {observed(page)}")
    click(page, proceed, "continue")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if fixture_recorded_models():
            break
        time.sleep(0.2)
    else:
        raise SystemExit(
            "the private fixture did not record the authenticated Models request; "
            "the Continue result is not claimed")
    # A verified key opens the client list by itself. Claude Code is the only
    # client here, so the only Set up button is the one in its row.
    page = wait_for(lambda current: find(current, ["Claude Code"]) is not None
                    and find(current, SET_UP) is not None,
                    "the client list with the installed Claude Code row")
    click(page, find(page, SET_UP), "set-up")
    deadline = time.time() + WAIT_SECONDS
    while time.time() < deadline:
        current = settings_bytes()
        if current is not None and current != original:
            break
        time.sleep(1.0)
    else:
        raise SystemExit("Set up did not change the synthetic Claude Code settings")
    if origin.encode("utf-8") not in current:
        raise SystemExit("the configured settings do not contain the loopback origin")
    page = capture("configured")
    write_evidence(True)
    print(f"ok    posted {len(clicks)} frontmost-proven clicks; the synthetic Claude Code settings changed")
else:
    page = capture("start")
    undo = find(page, UNDO)
    if undo is None:
        raise SystemExit(f"the Undo control is not visible; observed {observed(page)}")
    click(page, undo, "undo")
    deadline = time.time() + WAIT_SECONDS
    while time.time() < deadline:
        current = settings_bytes()
        if current == original:
            break
        time.sleep(1.0)
    else:
        raise SystemExit("Undo did not restore the original Claude Code settings bytes")
    page = capture("restored")
    write_evidence(True)
    print(f"ok    posted {len(clicks)} frontmost-proven click(s); Undo restored the original settings bytes")
PY
}

assert_configured_settings() {
  local settings=$1 key=$2 origin=$3 home=$4 originals=$5
  require_regular_file "$settings" "configured Claude Code settings" || return 1
  printf '%s' "$key" | "$PYTHON" -I -B -c '
import hashlib
import json
import os
import re
import stat
import sys

settings, origin, home, originals = sys.argv[1:5]
key = sys.stdin.read()
canonical_home = os.path.realpath(home)
settings_real = os.path.realpath(settings)
if not settings_real.startswith(canonical_home + os.sep + ".claude" + os.sep):
    sys.exit("the configured settings path is outside the synthetic Claude Code root")
info = os.lstat(settings)
if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
    sys.exit("the configured settings are not one regular non-symlink file")
if stat.S_IMODE(info.st_mode) != 0o600:
    sys.exit(f"configured settings mode is {stat.S_IMODE(info.st_mode):o}, expected 600")
with open(originals, "rb") as stream:
    original = stream.read()
with open(settings, "rb") as stream:
    configured = stream.read()
if configured == original:
    sys.exit("Set up left the original settings bytes unchanged")
try:
    document = json.loads(configured)
except ValueError as error:
    sys.exit(f"configured settings are not readable JSON: {error}")
env = document.get("env") or {}
permissions = document.get("permissions") or {}
if env.get("ANTHROPIC_BASE_URL") != origin:
    sys.exit("configured env.ANTHROPIC_BASE_URL is not the exact loopback fixture origin")
if env.get("ANTHROPIC_AUTH_TOKEN") != key:
    sys.exit("configured env.ANTHROPIC_AUTH_TOKEN is not exactly the synthetic fixture key")
if env.get("ALLOTO_MANAGED") != "1":
    sys.exit("configured env.ALLOTO_MANAGED is not the exact managed marker")
if env.get("KEEP") != "original":
    sys.exit("configured settings did not preserve the unrelated env.KEEP value")
if permissions.get("allow") != ["Read"]:
    sys.exit("configured settings did not preserve the unrelated permission entry")
state_real = os.path.realpath(os.path.join(home, "Library", "Application Support", "Alloto", "desktop"))
backups = os.path.join(state_real, "backups")
path = canonical_home
for part, private in (
        ("Library", False),
        ("Application Support", False),
        ("Alloto", True),
        ("desktop", True),
        ("backups", True)):
    path = os.path.join(path, part)
    info = os.lstat(path)
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        sys.exit(f"backup path component is not a real directory: {part}")
    if private and stat.S_IMODE(info.st_mode) != 0o700:
        sys.exit(f"backup path component mode is not 700: {part}")
if os.path.realpath(backups) != backups or not backups.startswith(state_real + os.sep):
    sys.exit("the backup root is redirected outside the synthetic Alloto state root")
# SetupStore hashes TargetContext::key() and seals both byte backups for this one
# write. forward-0 is the client file itself, moved here when the new one took its
# place: it keeps its own mode (seeded 600), and an editor may still hold it open.
target_digest = hashlib.sha256(b"claude-code@native").hexdigest()
expected = {
    ("files", "0.baseline"): 0o400,
    ("rollback", "0.rollback"): 0o400,
    ("rollback", "forward-0"): 0o600,
}
found = set()
mutations = set()
for base, directories, names in os.walk(backups):
    for name in directories:
        child = os.path.join(base, name)
        info = os.lstat(child)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            sys.exit(f"backup directory is not a real directory: {name}")
        if stat.S_IMODE(info.st_mode) != 0o700:
            sys.exit(f"backup directory is not private: {name}")
        if not os.path.realpath(child).startswith(backups + os.sep):
            sys.exit(f"backup directory is redirected outside the backup root: {name}")
    for name in names:
        child = os.path.join(base, name)
        info = os.lstat(child)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
            sys.exit(f"backup file is not one regular non-symlink file: {name}")
        if info.st_uid != os.getuid() or info.st_nlink != 1:
            sys.exit(f"backup file is not privately owned: {name}")
        if not os.path.realpath(child).startswith(backups + os.sep):
            sys.exit(f"backup file is redirected outside the backup root: {name}")
        parts = os.path.relpath(child, backups).split(os.sep)
        if (len(parts) != 4 or parts[0] != target_digest
                or not re.fullmatch(r"[A-Za-z0-9-]{1,80}", parts[1]) or tuple(parts[2:]) not in expected):
            sys.exit(f"unexpected Claude Code backup path: {name}")
        mode = expected[tuple(parts[2:])]
        if stat.S_IMODE(info.st_mode) != mode:
            sys.exit(f"backup file mode is {stat.S_IMODE(info.st_mode):o}, expected {mode:o}: {name}")
        with open(child, "rb") as stream:
            if stream.read() != original:
                sys.exit(f"backup does not hold the exact original settings bytes: {name}")
        found.add(tuple(parts[2:]))
        mutations.add(parts[1])
if found != set(expected) or len(mutations) != 1:
    sys.exit("missing files/0.baseline, rollback/0.rollback or rollback/forward-0 for one mutation")
' "$settings" "$origin" "$home" "$originals" || return 1
  echo "configured settings: exact Claude auth/base/managed fields, mode=600, unrelated keys preserved; sealed files/0.baseline and rollback/0.rollback, mode=400, and the moved original rollback/forward-0, mode=600, all hold exact original bytes"
}

assert_restored_settings() {
  local settings=$1 originals=$2 orig_mode=$3 mode
  require_regular_file "$settings" "restored Claude Code settings" || return 1
  mode=$(stat -f '%Lp' "$settings")
  [ "$mode" = "$orig_mode" ] ||
    { echo "FAIL: restored settings mode is $mode, expected $orig_mode" >&2; return 1; }
  "$PYTHON" -I -B -c '
import sys

with open(sys.argv[1], "rb") as stream:
    restored = stream.read()
with open(sys.argv[2], "rb") as stream:
    original = stream.read()
if restored != original:
    sys.exit("Undo did not restore the exact original settings bytes")
print(f"restored settings: exact original bytes ({len(restored)} bytes)")
' "$settings" "$originals" || return 1
}

assert_fixture_requests() {
  local evidence=$1 model=$2
  require_regular_file "$evidence" "loopback fixture evidence" || return 1
  "$PYTHON" -I -B -c '
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    document = json.load(stream)
requests = document.get("requests")
if document.get("loopback_only") is not True or not isinstance(requests, list) or not requests:
    sys.exit("the loopback fixture received no request")
for request in requests:
    if (not isinstance(request, dict) or request.get("authenticated") is not True
            or (request.get("method"), request.get("path"), request.get("status"),
                request.get("model"), request.get("rejected", False)) != (
                    "GET", "/v1/models", 200, sys.argv[2], None)):
        sys.exit("the loopback fixture recorded an unexpected request shape")
print(f"fixture: {len(requests)} authenticated GET /v1/models request(s) with model {sys.argv[2]}; no key recorded")
' "$evidence" "$model" || return 1
}

# The valid-port lane runs only inside one owned, private direct child of
# RUNNER_TEMP. It refuses a redirected root, a symlinked boundary, or an ACL on
# the root and its synthetic HOME/TMPDIR/XDG roots, so discovery and the
# configured files cannot escape that owned state.
require_owned_private_layout() {
  local root=$1 runner_temp=$2 canonical_root directory
  [ "$(canonical_dir "$(dirname "$root")")" = "$runner_temp" ] ||
    { echo "FAIL: the run root is not a direct child of RUNNER_TEMP" >&2; return 1; }
  canonical_root=$(canonical_dir "$root") || return 1
  for directory in "$root" "$root/home" "$root/home/.claude" "$root/tmp" \
    "$root/app-state" "$root/app-state/config" "$root/app-state/cache" \
    "$root/app-state/data" "$root/app-state/state" "$root/home/stub-bin"; do
    [ ! -L "$directory" ] ||
      { echo "FAIL: the owned layout must not contain a symlink: $directory" >&2; return 1; }
    case "$(canonical_dir "$directory")" in
      "$canonical_root" | "$canonical_root"/*) ;;
      *) echo "FAIL: an owned path is redirected outside the run root: $directory" >&2; return 1 ;;
    esac
  done
  local acl_listing="$root/layout-acl.txt"
  /bin/ls -lde "$root" "$root/home" "$root/tmp" "$root/app-state" >"$acl_listing" 2>/dev/null || true
  if grep -q '^ 0:' "$acl_listing"; then
    echo "FAIL: the owned layout must not carry an ACL" >&2
    return 1
  fi
}

# The valid-port ordinary-window lane. It reuses the reviewed install, digest,
# foreground, and disconnect controls, adds only the private loopback fixture
# and a bounded port exception, and claims nothing from a screenshot alone.
#
# Product prerequisites handed to the B owner (not met by this script):
#   * the test-endpoint window opens `setup_writes_enabled` and advertises
#     `Capabilities::ORDINARY.configure/undo`, or Configure/Undo stay disabled;
#   * its install status uses the normal HOME/discovery path (not the empty D0
#     snapshot), so the controlled `claude` shim and `$HOME/.claude` marker in
#     the synthetic root are seen as one installed Claude Code target;
#   * the session keeps the detached preferences/credential providers from #91.
# None of these is faked here; without them the lane fails pending.
run_window_setup() {
  local repo_root=$1 root=$2 installed_path=$3 installed_digest=$4
  local packaged_digest=$5 mounted_digest=$6 dmg=$7 dmg_bytes=$8 dmg_digest=$9
  local screenshot_path=${10} summary=${11} runner_temp=${12}
  local home_root="$root/home" tmp_root="$root/tmp" stub_root="$root/home/stub-bin"
  local state_root="$root/app-state" settings="$root/home/.claude/settings.json"
  local originals="$root/original-settings.json" fixture_config="$root/loopback-fixture.json"
  local evidence="$root/loopback-evidence.json"
  local out_log="$root/app.out.log" err_log="$root/app.err.log"
  local profile="$root/loopback-only.sb"
  local port key model origin network_observed confinement_observed
  local fg_before fg_after bounds orig_mode real_home
  local -a launch_env

  [ "${RUNNER_ARCH:-}" = "ARM64" ] ||
    fail "the window-setup lane requires the exact hosted RUNNER_ARCH=ARM64 marker"
  require_sandbox || fail "the OS egress proof is unavailable"
  real_home=$(canonical_dir "$HOME") || fail "the runner's real home is unavailable"
  seed_claude_fixture "$home_root" "$stub_root" "$originals" ||
    fail "could not seed the private synthetic Claude Code fixture"
  require_owned_private_layout "$root" "$runner_temp" ||
    fail "the synthetic HOME/TMPDIR/XDG layout is not the one owned private direct child"
  orig_mode=$(stat -f '%Lp' "$settings")
  [ "$orig_mode" = "600" ] || fail "the seeded settings are not private"

  start_loopback_fixture "$repo_root" "$root" ||
    fail "the private loopback fixture did not start"
  origin=$(read_fixture_field "$fixture_config" anthropic_base_url) ||
    fail "the fixture origin is unavailable"
  case "$origin" in
    http://127.0.0.1:*) port=${origin##*:} ;;
    *) fail "the fixture origin is not the literal loopback address: $origin" ;;
  esac
  case "$port" in
    '' | *[!0-9]*) fail "the fixture port is not a bare decimal number" ;;
  esac
  [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || fail "the fixture port is out of range"
  key=$(read_fixture_field "$fixture_config" api_key) || fail "the fixture key is unavailable"
  model=$(read_fixture_field "$fixture_config" model) || fail "the fixture model is unavailable"
  [ -n "$key" ] && [ -n "$model" ] ||
    fail "the fixture did not publish a complete configuration"

  write_loopback_sandbox "$profile" "$port" "$real_home" ||
    fail "could not write the bounded loopback and real-root confinement profile"
  network_observed=$(prove_sandbox_allows_only_fixture_loopback "$root" "$profile" "$port") ||
    fail "the bounded loopback sandbox control failed; see $root/loopback-control.err.log (not printed)"
  echo "Observed bounded loopback controls: $network_observed (only IPv4 TCP to the fixture port was allowed inside)"
  confinement_observed=$(prove_real_root_confinement "$root" "$profile" "$real_home") ||
    fail "the real-root read/write confinement control failed; see $root/confinement.err.log (not printed)"
  echo "Observed real-root confinement: $confinement_observed"

  [ "$(digest_file "$installed_path")" = "$installed_digest" ] ||
    fail "the installed executable digest changed before launch"
  printf '%s' "$key" | "$PBCOPY" ||
    fail "could not place the synthetic fixture key on the general pasteboard"
  launch_env=(
    "HOME=$home_root"
    "CFFIXED_USER_HOME=$home_root"
    "TMPDIR=$tmp_root/"
    "XDG_CONFIG_HOME=$state_root/config"
    "XDG_CACHE_HOME=$state_root/cache"
    "XDG_DATA_HOME=$state_root/data"
    "XDG_STATE_HOME=$state_root/state"
    "PATH=$stub_root"
    "LANG=en_US.UTF-8"
    "GITHUB_ACTIONS=${GITHUB_ACTIONS:-}"
    "RUNNER_ENVIRONMENT=${RUNNER_ENVIRONMENT:-}"
    "RUNNER_OS=${RUNNER_OS:-}"
    "RUNNER_ARCH=${RUNNER_ARCH:-}"
    "RUNNER_TEMP=$runner_temp"
    "ALLOTO_TEST_ENDPOINT_PORT=$port"
  )
  echo "Launching the installed test-endpoint copy with the synthetic HOME, the allowlisted environment, and the bounded loopback profile"
  (
    exec env -i "${launch_env[@]}" "$SANDBOX_EXEC" -f "$profile" "$installed_path"
  ) >"$out_log" 2>"$err_log" &
  APP_PID=$!

  fg_before=$(wait_for_foreground_window "$repo_root" "$APP_PID" 60) ||
    fail "could not prove the installed app's main window is frontmost; diagnostics remain in $out_log and $err_log (not printed)"
  bounds=$(prove_window_bounds "$repo_root" "$APP_PID" "${fg_before%% *}") ||
    fail "could not prove the installed window's global bounds"
  echo "Proven foreground window: $fg_before (bounds $bounds)"

  window_actions configure "$repo_root" "$APP_PID" "${fg_before%% *}" $bounds \
    "$settings" "$originals" "$root" "$model" "$origin" "$evidence" \
    "$SCREENCAPTURE" "$XCRUN" "$FOREGROUND_LOOKUP" ||
    fail "the ordinary window Configure sequence did not complete; no configuration is claimed"
  assert_configured_settings "$settings" "$key" "$origin" "$home_root" "$originals" ||
    fail "the configured Claude Code settings did not meet the private/backup requirements"
  window_actions undo "$repo_root" "$APP_PID" "${fg_before%% *}" $bounds \
    "$settings" "$originals" "$root" "$model" "$origin" "$evidence" \
    "$SCREENCAPTURE" "$XCRUN" "$FOREGROUND_LOOKUP" ||
    fail "the ordinary window Undo sequence did not complete; no restoration is claimed"
  assert_restored_settings "$settings" "$originals" "$orig_mode" ||
    fail "Undo did not restore the original Claude Code settings bytes and mode"
  fg_after=$(prove_foreground_window "$repo_root" "$APP_PID") ||
    fail "could not re-prove the installed window after the window actions"
  [ "$fg_after" = "$fg_before" ] ||
    fail "the proven PID/window/frontmost record changed during the window actions"
  [ "$(digest_file "$installed_path")" = "$installed_digest" ] ||
    fail "the installed executable digest changed during the window actions"

  kill -0 "$APP_PID" 2>/dev/null || fail "the installed app exited before the lane completed"
  "$SCREENCAPTURE" -x -o "-l${fg_before%% *}" "$screenshot_path" ||
    fail "screencapture failed for the proven foreground window"
  require_png_dimensions "$screenshot_path" >/dev/null ||
    fail "the retained final window capture is not a readable PNG"
  local screenshot_digest
  screenshot_digest=$(digest_file "$screenshot_path")
  echo "Final window capture: $screenshot_path sha256 $screenshot_digest (visual record only)"

  kill "$APP_PID" 2>/dev/null || true
  wait "$APP_PID" 2>/dev/null || true
  APP_PID=""
  stop_loopback_fixture "$root"
  assert_fixture_requests "$evidence" "$model" ||
    fail "the loopback Models request was not proven; no Test claim is made"
  local configured_digest restored_digest fixture_line
  configured_digest=$("$PYTHON" -I -B -c '
import hashlib
import sys

with open(sys.argv[1], "rb") as stream:
    print(hashlib.sha256(stream.read()).hexdigest())
' "$originals")
  restored_digest=$(digest_file "$settings")
  [ "$restored_digest" = "$configured_digest" ] ||
    fail "the restored settings digest does not match the original bytes"
  fixture_line=$("$PYTHON" -I -B -c '
import json
import sys

with open(sys.argv[1], encoding="utf-8") as stream:
    print(len(json.load(stream)["requests"]))
' "$evidence")

  if [ -n "$summary" ]; then
    {
      echo "### Installed ordinary window setup flow: window-setup"
      echo ""
      echo "Variant: installed alloto-desktop/test-endpoint package, zero arguments, \`ALLOTO_TEST_ENDPOINT_PORT=$port\` from the private #74 fixture, synthetic HOME, no real Key."
      echo "Configured launch profile: deny network-inbound and network-outbound; allow only outbound TCP to the one fixture port (\`remote tcp localhost:$port\`), then deny every IPv6 outbound; deny read/write of the runner's real \`.claude\`, \`.codex\`, \`Library/Application Support/Claude*\`, and \`Library/Application Support/Alloto\`."
      echo "Observed with that profile: \`$network_observed\` (IPv4 TCP to the fixture port allowed; same-port IPv6, a wrong loopback port, and UDP denied; all four controls were reachable outside before and after, so denial is not confused with absence)."
      echo "Observed real-root confinement: \`$confinement_observed\` (every existing real client/Alloto root read-denied; the exact deny-write rule denied an owned canary; the launched app still wrote its owned synthetic root)."
      echo "Runner markers passed to the app exactly as the hosted runner set them: \`GITHUB_ACTIONS\`, \`RUNNER_ENVIRONMENT\`, \`RUNNER_OS=macOS\`, \`RUNNER_ARCH=ARM64\`; the app ran with \`env -i\` and the explicit allowlist, including the same canonical \`RUNNER_TEMP\` used to create the run root."
      echo ""
      echo "- package DMG: \`$(basename "$dmg")\`"
      echo "- DMG bytes: $dmg_bytes"
      echo "- DMG sha256: \`$dmg_digest\`"
      echo "- packaged app executable sha256: \`$packaged_digest\`"
      echo "- DMG-mounted executable sha256: \`$mounted_digest\`"
      echo "- installed app executable: \`$installed_path\`"
      echo "- installed executable sha256: \`$installed_digest\`; matched before launch"
      echo "- synthetic layout: one owned private direct child of \`RUNNER_TEMP\` with \`HOME=CFFIXED_USER_HOME=<R>/home\`, \`TMPDIR=<R>/tmp/\`, and \`XDG_{CONFIG,CACHE,DATA,STATE}_HOME=<R>/app-state/*\`; no inherited environment, \`CLAUDE_CONFIG_DIR\`/\`CODEX_HOME\` override, symlinked boundary, or ACL; the controlled \`claude\` discovery shim is the only \`PATH\` entry"
      echo "- foreground main window: \`$fg_before\`; bounds \`$bounds\`; every click was posted through the Tart-proven \`macos-input.swift\` at the global OCR centre, and this exact PID/window/bounds was re-proven frontmost immediately before and after each click (no occlusion guard; a covered window simply fails the file or fixture evidence); every capture used \`-o\` (no shadow) with the image scale checked against those bounds; the same window and executable digest were re-proven after the sequence"
      echo "- interactions: Paste -> Continue -> Set up -> Undo; screenshots and OCR located controls only, and the authenticated fixture request had to be recorded before Continue was accepted"
      echo "- loopback fixture: $fixture_line authenticated \`GET /v1/models\` request(s) with the fixed synthetic key and model \`$model\`; the key value was not recorded or printed"
      echo "- Claude Code configuration (synthetic HOME): file mode 600; \`env.ANTHROPIC_BASE_URL\` exactly the loopback origin, \`env.ANTHROPIC_AUTH_TOKEN\` exactly the synthetic key (not printed), \`env.ALLOTO_MANAGED=1\`, and unrelated env/permission entries preserved"
      echo "- Alloto backups: private, contained, non-symlink directories mode 700; the native Claude Code mutation's \`files/0.baseline\` and \`rollback/0.rollback\` are both sealed mode 400, \`rollback/forward-0\` is the moved original file at its own mode 600, and all three hold the exact original settings bytes"
      echo "- Undo: the exact original Claude Code settings bytes and mode were restored ($restored_digest)"
      echo "- final capture: \`$(basename "$screenshot_path")\` sha256 \`$screenshot_digest\` (visual record only; not evidence of the result)"
      echo "- launch path: installed copy only; the build-tree app was never launched"
      echo ""
      echo "#### Explicitly not claimed"
      echo ""
      echo "- no real API key, real user configuration, production endpoint, or production traffic"
      echo "- the workflow's own pre/post hash of the runner's real \`.claude\`, \`.codex\`, \`Library/Application Support/Claude*\`, and \`Library/Application Support/Alloto\` is separate evidence; this script itself only stat-probes those roots and never reads their contents"
      echo "- no signing, notarization, Gatekeeper/quarantine trial, upload, installer upload, or publication"
      echo "- no updater staging, promotion, activation, two-version upgrade, or rollback"
      echo "- no native keychain, saved-key reopen, or durable preferences are claimed; both stores stay detached"
      echo "- Windows installation/launch remains unproven"
      echo ""
    } >>"$summary"
  fi

  echo "ok    the installed ordinary window tested the synthetic key against the private loopback fixture, configured Claude Code privately, and restored the original bytes"
  echo "      no real key, production traffic, upload, publication, signing, or updater action was used"
}

# The manual local lane accepts only the built executable with both the seam
# variable and the manual opt-in, so an installed or regular build cannot stand
# in for it.
require_manual_window_marker() {
  local path=$1 listing=$2
  list_binary_strings "$path" "$listing" || return 1
  grep -qF -- "$MANUAL_HOME_ARG" "$listing" ||
    { echo "FAIL: the built executable lacks $MANUAL_HOME_ARG: $path" >&2; return 1; }
  grep -qF "$TEST_ENDPOINT_MARKER" "$listing" ||
    { echo "FAIL: the built executable lacks $TEST_ENDPOINT_MARKER: $path" >&2; return 1; }
  echo "ok    built executable contains the manual opt-in and the test-endpoint seam"
}

# Build the exact checked worktree binary before this lane, then pass it with
# `--manual-binary`; the installed smoke never builds or launches a build-tree
# app by itself.

# One owned synthetic root: private Claude Code settings, a private Codex TOML
# and auth file, and two executable discovery stubs. The original bytes are
# copied next to the root for the exact-restore check; no real file is read.
seed_local_fixture() {
  local root=$1 home="$1/home" originals="$1/originals" stub="$1/home/stub-bin"
  local app_support="$home/Library/Application Support"
  mkdir -p "$home/.claude" "$home/.codex" "$app_support" "$root/tmp" \
    "$root/app-state/config" "$root/app-state/cache" "$root/app-state/data" \
    "$root/app-state/state" "$originals" "$stub" || return 1
  chmod 700 "$root" "$home" "$home/.claude" "$home/.codex" "$home/Library" \
    "$app_support" "$root/tmp" "$root/app-state" "$root/app-state/config" \
    "$root/app-state/cache" "$root/app-state/data" "$root/app-state/state" \
    "$originals" "$stub" || return 1

  printf '%s\n' '{"env":{"KEEP":"original"},"permissions":{"allow":["Read"]}}' \
    >"$home/.claude/settings.json" || return 1
  chmod 600 "$home/.claude/settings.json" || return 1
  cp "$home/.claude/settings.json" "$originals/claude-settings.json" || return 1
  chmod 600 "$originals/claude-settings.json" || return 1

  cat >"$home/.codex/config.toml" <<'TOML' || return 1
# synthetic local acceptance fixture
model = "gpt-5"
approval_policy = "on-request"

[model_providers.keep]
name = "Keep"
base_url = "https://keep.example/v1"
TOML
  chmod 600 "$home/.codex/config.toml" || return 1
  cp "$home/.codex/config.toml" "$originals/codex-config.toml" || return 1
  chmod 600 "$originals/codex-config.toml" || return 1

  printf '%s\n' '{"OPENAI_API_KEY":"synthetic-placeholder-not-a-key"}' \
    >"$home/.codex/auth.json" || return 1
  chmod 600 "$home/.codex/auth.json" || return 1
  cp "$home/.codex/auth.json" "$originals/codex-auth.json" || return 1
  chmod 600 "$originals/codex-auth.json" || return 1

  for name in claude codex; do
    printf '%s\n' '#!/bin/sh' 'exit 0' >"$stub/$name" || return 1
    chmod 755 "$stub/$name" || return 1
  done
}

# One embedded monitor drives the manual lane and its offline self-checks:
#   phases (default)    wait for the authenticated Models request, then both
#                       configured client files; the window must stay alive.
#   check-restored      after the app exits normally, require the exact original
#                       bytes and modes, the original absence/restoration of
#                       Codex auth, and no leftover sibling in .codex.
#   probe-configured / probe-restored are non-waiting modes for offline tests.
# The Codex TOML is parsed with the standard tomllib, so a nested counterfeit
# `model_provider`/`model` or a missing preserved `[model_providers.keep]` key
# fails, and so does any change to the Codex sign-in. Managed credentials must match the pinned public fixture key, not a
# value read from the run root.
local_monitor() {
  local mode=$1 home=$2 origin=$3 model=$4 evidence=$5 originals=$6 pid=$7
  "$PYTHON" -I -B - "$home" "$origin" "$model" "$evidence" "$originals" "$pid" "$mode" "$LOCAL_WINDOW_PUBLIC_KEY" <<'PY'
import json
import os
import stat
import sys
import time
import tomllib

home, origin, model, evidence_path, originals, pid, mode, key = sys.argv[1:9]
settings = os.path.join(home, ".claude", "settings.json")
codex_config = os.path.join(home, ".codex", "config.toml")
codex_auth = os.path.join(home, ".codex", "auth.json")
original_settings = os.path.join(originals, "claude-settings.json")
original_config = os.path.join(originals, "codex-config.toml")
original_auth = os.path.join(originals, "codex-auth.json")
MODEL_TIMEOUT = 900
CONFIGURE_TIMEOUT = 900


def alive():
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except (PermissionError, ValueError):
        return True
    return True


def private(path):
    try:
        return stat.S_IMODE(os.stat(path).st_mode) == 0o600
    except OSError:
        return False


def same_bytes(current, original):
    try:
        with open(current, "rb") as stream:
            now = stream.read()
        with open(original, "rb") as stream:
            before = stream.read()
    except OSError:
        return False
    return now == before


def models_requests():
    try:
        with open(evidence_path, encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return 0
    requests = document.get("requests")
    if document.get("loopback_only") is not True or not isinstance(requests, list):
        return 0
    return sum(
        1 for request in requests
        if isinstance(request, dict)
        and (request.get("method"), request.get("path"), request.get("status"),
             request.get("model")) == ("GET", "/v1/models", 200, model)
        and request.get("authenticated") is True
        and request.get("rejected") is None
    )


def claude_configured():
    if not private(settings):
        return False
    try:
        with open(settings, encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return False
    environment = document.get("env")
    return (
        isinstance(environment, dict)
        and environment.get("ANTHROPIC_BASE_URL") == origin
        and environment.get("ANTHROPIC_AUTH_TOKEN") == key
        and environment.get("ALLOTO_MANAGED") == "1"
        and environment.get("KEEP") == "original"
        and document.get("permissions") == {"allow": ["Read"]}
    )


def codex_configured():
    if not (private(codex_config) and private(codex_auth)):
        return False
    try:
        with open(codex_config, "rb") as stream:
            document = tomllib.load(stream)
        # tomllib parses structure only, so the unrelated comment preservation
        # is checked separately from the parsed top-level fields and table.
        with open(codex_config, encoding="utf-8") as stream:
            comment = "# synthetic local acceptance fixture" in stream.read()
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        return False
    return (
        isinstance(document, dict)
        and document.get("model_provider") == "alloto"
        and document.get("model") == model
        and document.get("approval_policy") == "on-request"
        and document.get("model_providers") == {
            "keep": {"name": "Keep", "base_url": "https://keep.example/v1"},
            "alloto": {
                "name": "Alloto",
                "base_url": origin + "/v1",
                "wire_api": "responses",
                "experimental_bearer_token": key,
            },
        }
        and comment
        and same_bytes(codex_auth, original_auth)
    )


def restored():
    if not (private(settings) and private(codex_config)):
        return False
    for current, original in ((settings, original_settings),
                              (codex_config, original_config)):
        if not same_bytes(current, original):
            return False
    # The seeded auth file must be restored byte-for-byte; if a run had no
    # original auth, undo must leave it absent instead.
    auth_original = os.path.lexists(original_auth)
    if auth_original:
        if not (private(codex_auth) and same_bytes(codex_auth, original_auth)):
            return False
    elif os.path.lexists(codex_auth):
        return False
    try:
        entries = set(os.listdir(os.path.dirname(codex_config)))
    except OSError:
        return False
    expected = {"config.toml"} | ({"auth.json"} if auth_original else set())
    return entries == expected


if mode == "probe-configured":
    raise SystemExit(0 if (claude_configured() and codex_configured()) else 1)
if mode == "probe-restored":
    raise SystemExit(0 if restored() else 1)
if mode == "check-restored":
    if not restored():
        raise SystemExit("FAIL: the original bytes and modes were not restored after normal exit")
    print("PHASE ok: both clients restored the exact original bytes and modes after normal exit", flush=True)
    raise SystemExit(0)


def wait(label, check, seconds):
    print(f"Waiting for {label} ...", flush=True)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        if not alive():
            raise SystemExit(f"FAIL: the window closed before the {label} phase finished; no success is claimed")
        time.sleep(0.5)
    raise SystemExit(f"FAIL: timed out waiting for the {label} phase; no success is claimed")


if not alive():
    raise SystemExit("FAIL: the window closed before any phase ran")
wait("authenticated Models request from the exact fixture key (Paste, then Continue)",
     lambda: models_requests() >= 1, MODEL_TIMEOUT)
print("PHASE ok: the fixture recorded an authenticated GET /v1/models for the synthetic key", flush=True)
wait("configure (Set up on Claude Code, then on Codex)",
     lambda: claude_configured() and codex_configured(), CONFIGURE_TIMEOUT)
print("PHASE ok: both managed files parsed (TOML via tomllib), unrelated values preserved, mode 600", flush=True)
PY
}

# The manual, user-run lane. It starts no hosted runner, mounts no DMG, and
# never reads the real home: the only network route the app can use is the
# fixed literal loopback fixture, and the only writable client/config state is
# the owned synthetic root passed as the validated manual home.
run_local_window_setup() {
  local repo_root=$1 binary=$2
  [ "${GITHUB_ACTIONS:-}" != "true" ] ||
    fail "local-window-setup refuses GitHub-hosted markers; it is not CI evidence"
  [ "$(uname -s)" = "Darwin" ] || fail "local-window-setup requires macOS"
  "$PYTHON" -I -B -c 'import tomllib' >/dev/null 2>&1 ||
    fail "local-window-setup requires python3 with the standard tomllib module (Python 3.11+)"

  local source_port
  source_port=$(sed -n 's/^pub const MANUAL_WINDOW_PORT: u16 = \([0-9][0-9]*\);$/\1/p' \
    "$repo_root/crates/alloto-desktop/src/ui/ordinary.rs")
  [ -n "$source_port" ] ||
    fail "could not read MANUAL_WINDOW_PORT from the checked source"
  [ "$source_port" = "$LOCAL_WINDOW_PORT" ] ||
    fail "script port $LOCAL_WINDOW_PORT does not match the checked MANUAL_WINDOW_PORT $source_port"

  local digest parent root home stub originals
  local evidence config_listing
  local out_log err_log origin port key model
  binary=$(require_within "$repo_root" "$binary" "manual window executable") ||
    fail "the manual window executable must come from the checked worktree"
  digest=$(digest_file "$binary") || fail "could not hash the given executable"

  parent=$(canonical_dir "${TMPDIR:-/tmp}") || fail "the system temporary directory is unavailable"
  root=$(mktemp -d "$parent/alloto-installed-smoke-XXXXXX") ||
    fail "could not create the synthetic root"
  case "$root" in
    "$parent"/alloto-installed-smoke-??????) ;;
    *) fail "the synthetic root is not one private direct child of $parent" ;;
  esac
  [ ! -L "$root" ] || fail "the synthetic root must not be a symlink"
  trap cleanup EXIT INT TERM HUP
  home="$root/home"
  stub="$root/home/stub-bin"
  originals="$root/originals"
  evidence="$root/loopback-evidence.json"
  out_log="$root/app.out.log"
  err_log="$root/app.err.log"
  config_listing="$root/binary-strings.txt"

  seed_local_fixture "$root" || fail "could not seed the owned synthetic fixture"
  require_manual_window_marker "$binary" "$config_listing" ||
    fail "the given executable does not expose the manual opt-in"

  start_loopback_fixture "$repo_root" "$root" "$LOCAL_WINDOW_PORT" manual ||
    fail "the private #74 fixture did not start on 127.0.0.1:$LOCAL_WINDOW_PORT"
  origin=$(read_fixture_field "$root/loopback-fixture.json" anthropic_base_url) ||
    fail "the fixture origin is unavailable"
  port=${origin##*:}
  [ "$origin" = "http://127.0.0.1:$LOCAL_WINDOW_PORT" ] && [ "$port" = "$LOCAL_WINDOW_PORT" ] ||
    fail "the fixture did not publish the fixed literal loopback origin"
  key=$(read_fixture_field "$root/loopback-fixture.json" api_key) ||
    fail "the fixture key is unavailable"
  [ "$key" = "$LOCAL_WINDOW_PUBLIC_KEY" ] ||
    fail "the fixture did not publish the pinned public manual key"
  model=$(read_fixture_field "$root/loopback-fixture.json" model) ||
    fail "the fixture model is unavailable"
  [ -n "$model" ] || fail "the fixture configuration is incomplete"

  local -a launch_env
  launch_env=(
    "HOME=$home"
    "CFFIXED_USER_HOME=$home"
    "TMPDIR=$root/tmp/"
    "XDG_CONFIG_HOME=$root/app-state/config"
    "XDG_CACHE_HOME=$root/app-state/cache"
    "XDG_DATA_HOME=$root/app-state/data"
    "XDG_STATE_HOME=$root/app-state/state"
    "PATH=$stub"
    "LANG=en_US.UTF-8"
    "RUNNER_TEMP=$parent"
  )
  echo "Launching the built ordinary window with the clean synthetic environment"
  # The clipboard is never overwritten; the app won't retain a different paste.
  printf '\nPublic fixture key (copy it before clicking Paste):\n%s\n\n' "$LOCAL_WINDOW_PUBLIC_KEY"
  (
    exec env -i "${launch_env[@]}" "$binary" "$MANUAL_HOME_ARG" "$root"
  ) >"$out_log" 2>"$err_log" &
  APP_PID=$!

  sleep 3
  kill -0 "$APP_PID" 2>/dev/null ||
    fail "the manual window exited at startup; diagnostics remain in $err_log (not printed)"
  cat <<EOF

The ordinary window is open. In this order, using the visible buttons:
  1. Copy the public fixture key printed above, then click Paste
  2. Continue         (success opens Clients; a refused key stays here and shows the reason)
  3. Set up, on the Claude Code row  (wait until the row says Written)
  4. Set up, on the Codex row        (wait until the row says Written)
  5. Undo all         (wait until both rows show Set up again)
  6. Close the window normally (Command-Q or close the last window)

This script waits for the authenticated Models request and the parsed managed
settings while you configure. It never closes the window for you. After you
click Undo all and the window exits normally, it rechecks the original bytes and
modes and the auth file. Synthetic root: $root
EOF

  local_monitor phases "$home" "$origin" "$model" "$evidence" "$originals" "$APP_PID" ||
    fail "the manual window phases did not complete; synthetic root retained at $root"
  cat <<'EOF'

Both files are verified. Click Undo all now, wait for the UI to show the result,
then close the window normally (Command-Q, or close the last window).
EOF

  local waited=0 exit_status=0
  while kill -0 "$APP_PID" 2>/dev/null; do
    if [ "$waited" -ge "$LOCAL_EXIT_TIMEOUT" ]; then
      fail "timed out waiting for the window to close after Undo; no success is claimed"
    fi
    sleep 1
    waited=$((waited + 1))
  done
  set +e
  wait "$APP_PID"
  exit_status=$?
  set -e
  APP_PID=""
  [ "$exit_status" -eq 0 ] ||
    fail "the window exited abnormally (status $exit_status); failed, no success is claimed"
  local_monitor check-restored "$home" "$origin" "$model" "$evidence" "$originals" "" ||
    fail "the window exited before Undo restored both original client files; not executed or failed, no success is claimed"
  echo "Observed manual window build sha256: $digest"
  echo "Observed fixture requests: $(read_fixture_evidence_count "$evidence") redacted row(s)"
  stop_loopback_fixture "$root"
  [ "$(digest_file "$binary")" = "$digest" ] ||
    fail "the built executable digest changed during the run"

  echo "ok    the manual window tested the synthetic key against the fixed loopback fixture,"
  echo "      configured Claude Code and Codex under the synthetic root, Undo restored the exact"
  echo "      original bytes and modes after the window exited normally; no real Keychain,"
  echo "      preference store, client file, production endpoint, GitHub marker, upload, or"
  echo "      publication was used; synthetic root retained for inspection: $root"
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
  local validator="" screenshot="" summary="" mode="probe" test_endpoint_port="" manual_binary=""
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
      --manual-binary)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        manual_binary=$2
        shift 2
        ;;
      --test-endpoint-port)
        [ "$#" -ge 2 ] || { usage >&2; return 2; }
        test_endpoint_port=$2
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
    probe | ordinary | test-endpoint | window-setup | local-window-setup) ;;
    *) echo "FAIL: --mode must be probe, ordinary, test-endpoint, window-setup, or local-window-setup: $mode" >&2; return 2 ;;
  esac
  if [ "$mode" = "probe" ]; then
    [ -n "$validator" ] || { echo "FAIL: --validator is required for --mode probe" >&2; return 2; }
  else
    [ -z "$validator" ] ||
      { echo "FAIL: --validator is only valid with --mode probe" >&2; return 2; }
  fi
  if [ "$mode" = "test-endpoint" ]; then
    case "$test_endpoint_port" in
      '' | *[!0-9]*)
        echo "FAIL: --test-endpoint-port must be a bare decimal port: '$test_endpoint_port'" >&2
        return 2
        ;;
    esac
  else
    [ -z "$test_endpoint_port" ] ||
      { echo "FAIL: --test-endpoint-port is only valid with --mode test-endpoint" >&2; return 2; }
  fi
  if [ "$mode" = "local-window-setup" ]; then
    [ -z "$screenshot" ] ||
      { echo "FAIL: --screenshot is not used by --mode local-window-setup" >&2; return 2; }
    [ -z "$summary" ] ||
      { echo "FAIL: --github-summary is not used by --mode local-window-setup" >&2; return 2; }
    [ -n "$manual_binary" ] ||
      { echo "FAIL: --manual-binary is required for --mode local-window-setup" >&2; return 2; }
    local local_repo
    local_repo=$(canonical_dir "$(dirname "${BASH_SOURCE[0]}")/../..") || return 1
    run_local_window_setup "$local_repo" "$manual_binary"
    return $?
  fi
  [ -z "$manual_binary" ] ||
    { echo "FAIL: --manual-binary is only valid with --mode local-window-setup" >&2; return 2; }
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
  local runner_temp=$RUNNER_TEMP
  if [ "$mode" = "window-setup" ]; then
    runner_temp=$(canonical_dir "$runner_temp") || fail "the hosted RUNNER_TEMP is unavailable"
  fi
  root=$(mktemp -d "${runner_temp%/}/alloto-installed-smoke-XXXXXX")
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
  require_dmg_variant "$mode" "$dmg" || fail "packaged DMG is not the variant this mode launches"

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
    { fail "hdiutil attach failed; see $root/hdiutil-attach.log (not printed)"; }
  MOUNTED=1

  local mounted_exe mounted_digest installed_app installed_exe installed_digest
  mounted_exe="$mount_point/Alloto.app/Contents/MacOS/alloto-desktop"
  require_regular_file "$mounted_exe" "DMG-mounted app executable"
  mounted_digest=$(digest_file "$mounted_exe")
  [ "$mounted_digest" = "$packaged_digest" ] ||
    fail "the DMG-mounted executable differs from the packaged app executable"
  echo "DMG-mounted executable sha256: $mounted_digest (matched)"
  # Without it people open the app from the disk image, where it cannot update.
  [ "$(readlink "$mount_point/Applications")" = "/Applications" ] ||
    fail "the DMG has no Applications shortcut to drag the app onto"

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

  local marker_listing="$root/$TEST_ENDPOINT_MARKER.txt"
  if [ "$mode" = "test-endpoint" ] || [ "$mode" = "window-setup" ]; then
    require_test_endpoint_marker "$installed_path" "$marker_listing" ||
      fail "the installed test-endpoint build lacks $TEST_ENDPOINT_MARKER"
  else
    require_no_test_endpoint_marker "$installed_path" "$marker_listing" ||
      fail "the installed regular build unexpectedly contains $TEST_ENDPOINT_MARKER"
  fi

  if [ "$mode" = "window-setup" ]; then
    run_window_setup "$repo_root" "$root" "$installed_path" "$installed_digest" \
      "$packaged_digest" "$mounted_digest" "$dmg" "$dmg_bytes" "$dmg_digest" \
      "$screenshot_path" "$summary" "$runner_temp"
    echo "Run root retained for inspection: $root"
    return 0
  fi

  if [ "$mode" = "ordinary" ] || [ "$mode" = "test-endpoint" ]; then
    local window_variant=regular
    [ "$mode" = "test-endpoint" ] && window_variant=test-endpoint
    run_ordinary_window "$repo_root" "$root" "$installed_path" "$installed_digest" \
      "$packaged_digest" "$mounted_digest" "$dmg" "$dmg_bytes" "$dmg_digest" \
      "$screenshot_path" "$summary" "$window_variant" "$test_endpoint_port"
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
    echo "Installed app did not write the probe marker within 45 seconds; diagnostics remain in $out_log and $err_log (not printed)" >&2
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
