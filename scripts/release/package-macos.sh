#!/usr/bin/env bash
# Usage: bash scripts/release/package-macos.sh [--dry-run] [--test-only-smoke] (Python 3.11+)
set -euo pipefail
checker="$(dirname "${BASH_SOURCE[0]}")/check-packaging-config.py"

case "$#:${1:-}" in
  0:)
    exec python3 -B "$checker" --package macos
    ;;
  1:--dry-run)
    exec python3 -B "$checker" --dry-run macos
    ;;
  1:--test-only-smoke)
    exec python3 -B "$checker" --package macos --test-only-smoke
    ;;
  2:--dry-run:--test-only-smoke | 2:--test-only-smoke:--dry-run)
    echo 'Usage: bash scripts/release/package-macos.sh [--dry-run] [--test-only-smoke]' >&2
    echo 'FAIL: --dry-run and --test-only-smoke are mutually exclusive' >&2
    exit 2
    ;;
  1:--help | 1:-h)
    echo 'Usage: bash scripts/release/package-macos.sh [--dry-run] [--test-only-smoke]'
    echo '  --test-only-smoke  explicit test-only installed-smoke feature build; no updater archive'
    ;;
  *)
    echo 'Usage: bash scripts/release/package-macos.sh [--dry-run] [--test-only-smoke]' >&2
    exit 2
    ;;
esac
