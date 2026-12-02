#!/bin/sh
# Builds the console-only OpenCode Bypass launcher for Linux (OpenCodeBypass).
#
#   ./build_console.sh              # output next to this script
#   ./build_console.sh -d ~/bin     # output into another folder
#
# Needs PyInstaller:   python3 -m pip install --user pyinstaller
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
SRC="$HERE/src"
DIST="$HERE"

while getopts "d:" opt; do
    case "$opt" in
        d) DIST=$(CDPATH= cd -- "$1" 2>/dev/null && pwd || echo "$1") ;;
        *) echo "usage: $0 [-d output_dir]" >&2; exit 2 ;;
    esac
done

PY=${OUC_PYTHON:-python3}
[ -d "$SRC" ] || { echo "source folder not found: $SRC" >&2; exit 1; }
mkdir -p "$DIST"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/opencode-bypass-build.XXXXXX")
trap 'rm -rf "$WORK"' EXIT INT TERM

if "$PY" -m PyInstaller --version >/dev/null 2>&1; then
    PYI="$PY -m PyInstaller"
elif command -v pyinstaller >/dev/null 2>&1; then
    PYI=pyinstaller
else
    echo "PyInstaller is not installed. Install it with:  $PY -m pip install --user pyinstaller" >&2
    exit 1
fi

ICON="$SRC/assets/opencodebypass.png"

# shellcheck disable=SC2086
"$PY" -m PyInstaller \
    --noconfirm --clean --onefile --console \
    --name OpenCodeBypass \
    --distpath "$DIST" \
    --workpath "$WORK/work" \
    --specpath "$WORK" \
    --paths "$SRC" \
    --add-data "$ICON:assets" \
    --add-data "$SRC/assets/opencodebypass.ico:assets" \
    --hidden-import psutil \
    --hidden-import PIL.Image \
    --hidden-import desktop_brand \
    --hidden-import ouc_common \
    --hidden-import opencode_extras_js \
    --hidden-import warp_keeper \
    --hidden-import zen_guard \
    --hidden-import zen_proxy \
    --hidden-import fichas \
    --hidden-import turbo \
    --hidden-import auto_resume \
    --hidden-import proxy_chain \
    --hidden-import tor_manager \
    --hidden-import vpn_detect \
    --hidden-import wg_manager \
    --hidden-import chat_handoff \
    --hidden-import ip_probe \
    --hidden-import opencode_extras \
    --hidden-import usage_stats \
    --hidden-import ouc_firewall \
    --hidden-import notices \
    --icon "$ICON" \
    "$SRC/console_app.py"

OUT="$DIST/OpenCodeBypass"
[ -f "$OUT" ] || { echo "expected output missing: $OUT" >&2; exit 1; }
chmod 755 "$OUT"
SIZE=$(du -h "$OUT" | cut -f1)
echo "Successfully built: $OUT ($SIZE)"
