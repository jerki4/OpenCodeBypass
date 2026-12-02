#!/bin/sh
# OpenCodeBypass by Unkn0Wms1337 — console launcher (Linux equivalent of OpenCodeBypass.bat).
set -u
SELF=$0
# Follow symlinks (install.sh links ~/.local/bin/opencodebypass to this file).
while [ -L "$SELF" ]; do
    LINK=$(readlink "$SELF")
    case $LINK in
        /*) SELF=$LINK ;;
        *) SELF=$(dirname -- "$SELF")/$LINK ;;
    esac
done
HERE=$(CDPATH= cd -- "$(dirname -- "$SELF")" && pwd)
cd "$HERE/src" || exit 1

PY=${OUC_PYTHON:-}
if [ -z "$PY" ]; then
    for cand in python3 python; do
        if command -v "$cand" >/dev/null 2>&1; then PY=$cand; break; fi
    done
fi
if [ -z "$PY" ]; then
    echo "Python 3 not found. Install it with your package manager (e.g. sudo pacman -S python)."
    exit 1
fi

PYVER=$("$PY" -c 'import sys; print("%d.%d" % sys.version_info[:2])' 2>/dev/null)
if [ -z "$PYVER" ] || [ "${PYVER%%.*}" -lt 3 ]; then
    echo "Python 3 is required (found: ${PYVER:-none})."
    exit 1
fi

if ! "$PY" -c 'import psutil' >/dev/null 2>&1; then
    echo "note: python 'psutil' is missing — process detection and clean restarts will be limited."
    echo "      install it with:  $PY -m pip install --user psutil   (or your package manager: python-psutil)"
fi

exec "$PY" console_app.py "$@"
