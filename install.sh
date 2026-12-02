#!/bin/sh
# Installs OpenCodeBypass into the user's XDG folders (no root needed):
#   ~/.local/bin/opencodebypass                       launcher
#   ~/.local/share/icons/hicolor/256x256/apps/…       icon
#   ~/.local/share/applications/opencodebypass.desktop  menu entry
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BIN="${XDG_BIN_HOME:-$HOME/.local/bin}"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"

mkdir -p "$BIN" "$DATA/icons/hicolor/256x256/apps" "$DATA/applications"

ln -sf "$HERE/OpenCodeBypass.sh" "$BIN/opencodebypass"
chmod +x "$HERE/OpenCodeBypass.sh"
cp -f "$HERE/src/assets/opencodebypass.png" "$DATA/icons/hicolor/256x256/apps/opencodebypass.png"

cat > "$DATA/applications/opencodebypass.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=OpenCodeBypass
GenericName=OpenCode IP rotation
Comment=Rotates OpenCode's exit IP and resumes the chat after the free limit
Exec=$BIN/opencodebypass
Icon=opencodebypass
Terminal=true
Categories=Development;Network;
Keywords=opencode;bypass;vpn;warp;tor;
StartupNotify=false
EOF

update-desktop-database "$DATA/applications" >/dev/null 2>&1 || true
gtk-update-icon-cache -f -t "$DATA/icons/hicolor" >/dev/null 2>&1 || true

echo "Installed:"
echo "  $BIN/opencodebypass"
echo "  $DATA/applications/opencodebypass.desktop"
case ":$PATH:" in
    *":$BIN:"*) ;;
    *) echo "note: $BIN is not on PATH — run it as $BIN/opencodebypass" ;;
esac
