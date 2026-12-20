#!/bin/bash
# macOS native credential first-save and upgrade proof.
#
# The current build creates the fixed Alloto Keychain item. A read-only build
# pinned from 380a224 (the pre-first-create build) must then read the same
# item, and the current build must read it again before deleting it.
#
# This script mutates a temporary keychain and the user's default-keychain
# preference. It refuses to run unless the caller explicitly opts in on a
# GitHub-hosted runner or a disposable Tart VM. It never reads, writes, logs,
# or prints a real key: only the synthetic value below is used.
set -euo pipefail

if [[ "${ALLOTO_NATIVE_CREDENTIAL_TEST:-}" != "1" ]]; then
  echo "SKIP credentials-native-upgrade: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment"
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
  echo "SKIP credentials-native-upgrade: macOS only"
  exit 0
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
crate_dir="$root/crates/alloto-credentials"
legacy_dir="$crate_dir/tests/upgrade/legacy-reader"
password="alloto-test-only-keychain"
synthetic_key="alloto-upgrade-test-key-not-a-real-secret"

# A disposable Tart VM may have neither a Rust toolchain nor network access.
# Such a caller may pass binaries built from this exact tree on the same
# architecture; GitHub-hosted CI leaves both unset and builds from source.
new_bin="${ALLOTO_CREDENTIAL_PROBE_BIN:-}"
old_bin="${ALLOTO_CREDENTIAL_LEGACY_BIN:-}"
if [[ -z "$new_bin" ]]; then
  target_dir="$(
    cd "$root"
    cargo metadata --no-deps --format-version 1 \
      | /usr/bin/python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])'
  )"
  new_bin="$target_dir/debug/examples/keychain_probe"
fi
if [[ -z "$old_bin" ]]; then
  old_bin="$legacy_dir/target/debug/alloto-credentials-legacy-reader"
fi

previous_default="$(
  /usr/bin/security default-keychain \
    | sed -e 's/^[[:space:]]*//' -e 's/^"//' -e 's/"$//'
)"
if [[ -z "$previous_default" ]]; then
  echo "no user default keychain to preserve" >&2
  exit 1
fi

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/alloto-credentials-upgrade.XXXXXX")"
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

if [[ -z "${ALLOTO_CREDENTIAL_PROBE_BIN:-}" ]]; then
  (
    cd "$root"
    cargo build --locked -p alloto-credentials --features macos-test-helper --example keychain_probe
  )
fi
if [[ -z "${ALLOTO_CREDENTIAL_LEGACY_BIN:-}" ]]; then
  (
    cd "$legacy_dir"
    cargo build --locked
  )
fi

helper_env=(
  ALLOTO_CREDENTIAL_TEST_HELPER=1
)
if [[ "$disposable_vm" == "true" ]]; then
  helper_env+=(ALLOTO_NATIVE_CREDENTIAL_TEST_DISPOSABLE_VM=1)
fi

printf '== credentials native upgrade proof ==\n'
printf 'synthetic_key_only=true\n'

create_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$new_bin" create)"
printf 'new_build_first_save=%s\n' "$(printf '%s\n' "$create_output" | tr '\n' ' ')"

legacy_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$old_bin")"
printf 'legacy_380a224_read=%s\n' "$legacy_output"

reopen_output="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$new_bin" read)"
printf 'new_build_reopen_read=%s\n' "$reopen_output"

status_output="$(env "${helper_env[@]}" "$new_bin" status)"
printf 'new_build_status=%s\n' "$status_output"

remove_output="$(env "${helper_env[@]}" "$new_bin" remove)"
printf 'new_build_remove=%s\n' "$remove_output"

if [[ "$legacy_output" != "MATCH" ]]; then
  echo "the pre-first-create build could not read the item created by the current build" >&2
  exit 1
fi
if [[ "$reopen_output" != "MATCH" ]]; then
  echo "the current build could not read the item again after the legacy read" >&2
  exit 1
fi
if [[ "$remove_output" != "REMOVED" ]]; then
  echo "the current build did not remove the item" >&2
  exit 1
fi

printf 'result=passed\n'