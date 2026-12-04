#!/bin/sh
SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
MAIN_PY="$SCRIPT_DIR/src/main.py"

if command -v python3 >/dev/null 2>&1 && python3 -c "import sys" >/dev/null 2>&1; then
    exec python3 "$MAIN_PY" "$@"
elif command -v python >/dev/null 2>&1 && python -c "import sys" >/dev/null 2>&1; then
    exec python "$MAIN_PY" "$@"
elif command -v py >/dev/null 2>&1 && py -3 -c "import sys" >/dev/null 2>&1; then
    exec py -3 "$MAIN_PY" "$@"
elif [ -x "$SCRIPT_DIR/.venv/Scripts/python.exe" ]; then
    exec "$SCRIPT_DIR/.venv/Scripts/python.exe" "$MAIN_PY" "$@"
elif [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    exec "$SCRIPT_DIR/.venv/bin/python" "$MAIN_PY" "$@"
else
    echo "Помилка: не знайдено інтерпретатор Python 3." >&2
    exit 127
fi