#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "$ROOT_DIR"

if [[ -x "/Users/cjw/.virtualenvs/sec_doc/bin/python" ]]; then
  PYTHON_BIN="/Users/cjw/.virtualenvs/sec_doc/bin/python"
else
  PYTHON_BIN="python"
fi

TIMESTAMP="$(date +"%Y%m%d_%H%M%S")"
OUTPUT_DIR="$ROOT_DIR/tests/manual_runs/$TIMESTAMP"

mkdir -p "$OUTPUT_DIR"

echo "Python: $PYTHON_BIN"
echo "Output: $OUTPUT_DIR"

"$PYTHON_BIN" main.py redact tests/fixtures -o "$OUTPUT_DIR" -r -s mask -v

echo
echo "Done."
echo "Report: $(find "$OUTPUT_DIR" -maxdepth 1 -name 'report_*.json' | head -n 1)"
