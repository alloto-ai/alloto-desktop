#!/bin/bash
# macOS app-bound cross-build check.
#
# The current build creates the fixed Alloto Keychain item with the default
# app-bound access object. A pinned read-only build from 380a224 is a different
# binary and must be denied (or require reauthorization), not read the item.
# This script does not claim a seamless upgrade.
#
# This script mutates a temporary keychain and the user's default-keychain
# preference. It refuses to run unless the caller explicitly opts in on a
# GitHub-hosted runner or a disposable Tart VM. It never reads, writes, logs,
# or prints a real key: only the synthetic value below is used.
set -euo pipefail

if [[ "${ALLOTO_NATIVE_CREDENTIAL_TEST:-}" != "1" ]]; then
  echo "SKIP credentials-native-cross-build: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment"
  exit 0
fi

hosted=false
disposable_vm=false
if [[ "${GITHUB_ACTIONS:-}" == "true" && "${RUNNER_ENVIRONMENT:-}" == "github-hosted" ]]; then
  hosted=true
fi
if [[ "${ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM:-}" == "1" ]]; then
  disposable_vm=true
fi
if [[ "$hosted" != "true" && "$disposable_vm" != "true" ]]; then
  echo "refusing to touch a keychain outside a GitHub-hosted runner or an explicitly disposable Tart VM" >&2
  exit 1
fi
if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "SKIP credentials-native-cross-build: macOS only"
  exit 0
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pinned_dir="$root/crates/alloto-credentials/tests/cross-build/pinned-380a224-reader"
password="alloto-test-only-keychain"
synthetic_key="alloto-cross-build-test-key-not-a-real-secret"

artifact_path() {
  /usr/bin/python3 -c '
import json
import sys

path = None
for line in sys.stdin:
    try:
        message = json.loads(line)
    except ValueError:
        continue
    executable = message.get("executable")
    if executable:
        path = executable
if path:
    print(path)
'
}

new_bin="${ALLOTO_CREDENTIAL_PROBE_BIN:-}"
pinned_bin="${ALLOTO_CREDENTIAL_PINNED_READER_BIN:-}"

if [[ -z "$new_bin" ]]; then
  new_bin="$(
    cd "$root"
    cargo build --locked -p alloto-credentials --features macos-test-helper \
      --example keychain_probe --message-format=json | artifact_path
  )"
fi
if [[ -z "$pinned_bin" ]]; then
  pinned_bin="$(
    cd "$pinned_dir"
    CARGO_TARGET_DIR="$pinned_dir/target" cargo build --locked --message-format=json | artifact_path
  )"
fi
if [[ -z "$new_bin" || -z "$pinned_bin" ]]; then
  echo "could not locate the current build or the pinned 380a224 reader" >&2
  exit 1
fi

previous_default="$(
  /usr/bin/security default-keychain \
    | sed -e 's/^[[:space:]]*//' -e 's/^"//' -e 's/"$//'
)"
if [[ -z "$previous_default" ]]; then
  echo "no user default keychain to preserve" >&2
  exit 1
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/alloto-credentials-cross-build.XXXXXX")"
keychain="$work_dir/alloto-credentials-test.keychain-db"
restore() {
  /usr/bin/security default-keychain -s "$previous_default" >/dev/null 2>&1 || true
  /usr/bin/security delete-keychain "$keychain" >/dev/null 2>&1 || true
  rm -rf "$work_dir"
}
trap restore EXIT INT TERM

/usr/bin/security create-keychain -p "$password" "$keychain"
/usr/bin/security unlock-keychain -p "$password" "$keychain"
/usr/bin/security default-keychain -s "$keychain"

helper_env=(
  ALLOTO_CREDENTIAL_TEST_HELPER=1
)
if [[ "$disposable_vm" == "true" ]]; then
  helper_env+=(ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1)
fi

printf '== credentials native app-bound cross-build check ==\n'
printf 'synthetic_key_only=true\n'

create_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$new_bin" create)"
printf 'new_build_first_save=%s\n' "$(printf '%s\n' "$create_output" | tr '\n' ' ')"

other_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" ALLOTO_EXPECT_DENIED=1 "$pinned_bin")"
printf 'other_build_read=%s\n' "$other_output"

reopen_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$new_bin" read)"
printf 'new_build_reopen_read=%s\n' "$reopen_output"

status_output="$(env "${helper_env[@]}" "$new_bin" status)"
printf 'new_build_status=%s\n' "$status_output"

remove_output="$(env "${helper_env[@]}" "$new_bin" remove)"
printf 'new_build_remove=%s\n' "$remove_output"

if [[ "$other_output" != "DENIED" ]]; then
  echo "the other build was not denied; the item is not app-bound" >&2
  exit 1
fi
if [[ "$reopen_output" != "MATCH" ]]; then
  echo "the current build could not read its own item again" >&2
  exit 1
fi
if [[ "$remove_output" != "REMOVED" ]]; then
  echo "the current build did not remove the item" >&2
  exit 1
fi

printf 'cross_build_reauthorization_required=true\n'
printf 'result=passed\n'
