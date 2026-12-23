#!/usr/bin/env bash
# Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint | --inplace-test | --source-only | --target-arch arm64 | --source-only --target-arch arm64] (Python 3.11+)
set -euo pipefail
checker="$(dirname "${BASH_SOURCE[0]}")/check-packaging-config.py"
if [ "$#" -eq 3 ] && [ "$1" = "--source-only" ] && [ "$2" = "--target-arch" ]; then
  exec python3 -B "$checker" --package macos --source-only --target-arch "$3"
fi
if [ "$#" -eq 2 ] && [ "$1" = "--target-arch" ]; then
  exec python3 -B "$checker" --package macos --target-arch "$2"
fi
case "$#:${1:-}" in
  0:) exec python3 -B "$checker" --package macos ;;
  1:--dry-run) exec python3 -B "$checker" --dry-run macos ;;
  1:--test-endpoint) exec python3 -B "$checker" --package macos --test-endpoint ;;
  1:--inplace-test) exec python3 -B "$checker" --package macos --inplace-test ;;
  1:--source-only) exec python3 -B "$checker" --package macos --source-only ;;
  1:--help | 1:-h) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint | --inplace-test | --source-only | --target-arch arm64 | --source-only --target-arch arm64]' ;;
  *) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint | --inplace-test | --source-only | --target-arch arm64 | --source-only --target-arch arm64]' >&2; exit 2 ;;
esac
