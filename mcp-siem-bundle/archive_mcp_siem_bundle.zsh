#!/usr/bin/env zsh
set -euo pipefail
SCRIPT_DIR=${0:A:h}
exec python3 "$SCRIPT_DIR/archive_mcp_siem_bundle.py" "$@"
