#!/bin/bash
# Forward app-bound cross-build check: old entry, new noninteractive reader.
#
# The existing cross-build check proves a pinned old *reader* is denied the item
# the current build created. This check covers the other direction: a pinned
# `62b4cb2` writer creates the fixed item with the default app-bound access
# object, then the current build's startup/background path
# (`read_noninteractive`) must fail closed instead of silently returning the old
# key. The old item must still be present and readable by the old build, so the
# user can reauthorize or re-enter the key.
#
# This script mutates a temporary keychain and the user's default-keychain
# preference. It refuses to run unless the caller explicitly opts in on a
# GitHub-hosted runner or a disposable Tart VM. It never reads, writes, logs, or
# prints a real key: only the synthetic value below is used. The presence check
# uses an attributes-only `security find-generic-password` query without `-w`,
# so it never asks for or prints the stored secret.
set -euo pipefail

if [[ "${ALLOTO_NATIVE_CREDENTIAL_TEST:-}" != "1" ]]; then
  echo "SKIP credentials-native-forward: set ALLOTO_NATIVE_CREDENTIAL_TEST=1 only in a disposable macOS environment"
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
  echo "SKIP credentials-native-forward: macOS only"
  exit 0
fi

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../../.." && pwd)"
writer_dir="$root/crates/alloto-credentials/tests/cross-build/pinned-62b4cb2-writer"
password="alloto-forward-synthetic-keychain"
synthetic_key="alloto-forward-cross-build-test-key-not-a-real-secret"
service="ai.alloto.desktop"
account="api-key"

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
old_writer_bin="${ALLOTO_CREDENTIAL_PINNED_WRITER_BIN:-}"

if [[ -z "$new_bin" ]]; then
  new_bin="$(
    cd "$root" && cargo build --locked -p alloto-credentials --features macos-test-helper \
      --example keychain_probe --message-format=json | artifact_path
  )"
fi
if [[ -z "$old_writer_bin" ]]; then
  old_writer_bin="$(
    cd "$writer_dir" && CARGO_TARGET_DIR="$writer_dir/target" \
      cargo build --locked --message-format=json | artifact_path
  )"
fi
if [[ -z "$new_bin" || -z "$old_writer_bin" ]]; then
  echo "could not locate the current build or the pinned 62b4cb2 writer" >&2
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

work_dir="$(mktemp -d "${TMPDIR:-/tmp}/alloto-credentials-forward.XXXXXX")"
keychain="$work_dir/alloto-credentials-forward.keychain-db"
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

printf '== credentials native forward noninteractive-read check ==\n'
printf 'synthetic_key_only=true\n'

old_create="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$old_writer_bin" create)"
printf 'old_build_create=%s\n' "$(printf '%s\n' "$old_create" | tr '\n' ' ')"
if ! printf '%s\n' "$old_create" | grep -qx 'STORED' \
  || ! printf '%s\n' "$old_create" | grep -qx 'MATCH'; then
  echo "the pinned old build did not create and verify its own item" >&2
  exit 1
fi

new_read="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" ALLOTO_EXPECT_DENIED=1 "$new_bin" read-noninteractive)"
printf 'new_build_noninteractive_read=%s\n' "$new_read"
if [[ "$new_read" != "DENIED" ]]; then
  echo "the new noninteractive reader did not fail closed on the old item" >&2
  exit 1
fi

# Attributes-only presence check: no `-w`, so the secret is never requested or
# printed. This proves the denied read did not delete or replace the old item.
if /usr/bin/security find-generic-password -s "$service" -a "$account" "$keychain" >/dev/null 2>&1; then
  printf 'old_item_preserved=true\n'
else
  echo "the old item disappeared after the new noninteractive read" >&2
  exit 1
fi

old_read="$(printf '%s' "$synthetic_key" | env "${helper_env[@]}" "$old_writer_bin" read)"
printf 'old_build_read_after_denial=%s\n' "$old_read"
if [[ "$old_read" != "MATCH" ]]; then
  echo "the pinned old build could not read its own preserved item" >&2
  exit 1
fi

# Saving the key again in the new build must make it loadable without a prompt.
new_key="$synthetic_key-saved-again"
new_save="$(printf '%s' "$new_key" | env "${helper_env[@]}" "$new_bin" replace | tr '\n' ' ')"
printf 'new_build_save=%s\n' "$new_save"
new_reload="$(printf '%s' "$new_key" | env "${helper_env[@]}" "$new_bin" read-noninteractive)"
printf 'new_build_noninteractive_read_after_save=%s\n' "$new_reload"
if [[ "$new_reload" != "MATCH" ]]; then
  echo "the new build cannot load the key it saved over the old item" >&2
  exit 1
fi

printf 'forward_noninteractive_reauthorization_required=true\n'
printf 'result=passed\n'
