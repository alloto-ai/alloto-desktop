#!/usr/bin/env bash
# Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint] (Python 3.11+)
set -euo pipefail
checker="$(dirname "${BASH_SOURCE[0]}")/check-packaging-config.py"
case "$#:${1:-}" in
  0:) exec python3 -B "$checker" --package macos ;;
  1:--dry-run) exec python3 -B "$checker" --dry-run macos ;;
  1:--test-endpoint) exec python3 -B "$checker" --package macos --test-endpoint ;;
  1:--help | 1:-h) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint]' ;;
  *) echo 'Usage: bash scripts/release/package-macos.sh [--dry-run | --test-endpoint]' >&2; exit 2 ;;
esac
