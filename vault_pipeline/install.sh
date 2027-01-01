#!/bin/sh
set -eu
umask 077

SOURCE_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
DEST=${1:-"$HOME/vault_pipeline"}
if [ "$#" -gt 2 ]; then
    echo "Usage: sh install.sh [NEW_INSTALL_DIRECTORY] [INVENTORY_CSV]" >&2
    exit 2
fi

command -v python3 >/dev/null 2>&1 || { echo "python3 is required" >&2; exit 1; }
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else "Python 3.10+ is required")'
mkdir -- "$DEST" || { echo "Choose a new directory; existing installations are never overwritten." >&2; exit 1; }
cp "$SOURCE_DIR/pipeline.py" "$SOURCE_DIR/test_pipeline.py" "$SOURCE_DIR/README.md" "$DEST/"
cp "$SOURCE_DIR/../mcp-siem-bundle/requirements.txt" "$DEST/requirements.txt"
python3 -m venv "$DEST/.venv"
"$DEST/.venv/bin/python" -m pip --disable-pip-version-check install -r "$DEST/requirements.txt"
"$DEST/.venv/bin/python" -m py_compile "$DEST/pipeline.py" "$DEST/test_pipeline.py"
"$DEST/.venv/bin/python" "$DEST/test_pipeline.py"
echo "Installed local-only pipeline at $DEST"
if [ "$#" -eq 2 ]; then
    "$DEST/.venv/bin/python" "$DEST/pipeline.py" run "$2" --output "$DEST/runs" --dry-run
fi
