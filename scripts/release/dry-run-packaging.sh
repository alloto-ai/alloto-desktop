#!/usr/bin/env bash
# Only validate the contract and print the plan; --require-tool also probes the standalone version.
set -euo pipefail
exec python3 -B "$(dirname "${BASH_SOURCE[0]}")/check-packaging-config.py" --dry-run all "$@"
