#!/usr/bin/env bash
# User-level install: no root needed. Copies the bundle to ~/.local/share/arbiter and links the commands into ~/.local/bin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
DEST="$DATA/arbiter"
BIN="$HOME/.local/bin"
mkdir -p "$DEST" "$BIN" "$DATA/applications"
cp -a "$HERE"/. "$DEST"/
ln -sf "$DEST/arbiter" "$BIN/arbiter"
ln -sf "$DEST/arbiter-gui" "$BIN/arbiter-gui"
sed "s|Exec=arbiter-gui|Exec=$DEST/arbiter-gui|" "$HERE/arbiter.desktop" > "$DATA/applications/arbiter.desktop"
# Every size the theme spec knows, so menus, docks and the window switcher all get a sharp icon instead of a generic one.
for png in "$HERE"/icons/arbiter-*.png; do
  s="${png##*-}"
  s="${s%.png}"
  mkdir -p "$DATA/icons/hicolor/${s}x${s}/apps"
  cp "$png" "$DATA/icons/hicolor/${s}x${s}/apps/arbiter.png"
done
# Desktops cache icons and .desktop files: refresh both so the icon shows without logging out.
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -f -t -q "$DATA/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null && update-desktop-database -q "$DATA/applications" 2>/dev/null || true
echo "Installed. Run 'arbiter-gui' or find Arbiter in your applications menu. Make sure $BIN is on your PATH."
