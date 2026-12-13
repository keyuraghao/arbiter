#!/usr/bin/env bash
# User-level install: no root needed. Copies the bundle to ~/.local/share/arbiter and links the commands into ~/.local/bin.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${XDG_DATA_HOME:-$HOME/.local/share}/arbiter"
BIN="$HOME/.local/bin"
mkdir -p "$DEST" "$BIN" "${XDG_DATA_HOME:-$HOME/.local/share}/applications" "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"
cp -a "$HERE"/. "$DEST"/
ln -sf "$DEST/arbiter" "$BIN/arbiter"
ln -sf "$DEST/arbiter-gui" "$BIN/arbiter-gui"
sed "s|Exec=arbiter-gui|Exec=$DEST/arbiter-gui|" "$HERE/arbiter.desktop" > "${XDG_DATA_HOME:-$HOME/.local/share}/applications/arbiter.desktop"
cp "$HERE/arbiter.png" "${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps/arbiter.png"
echo "Installed. Run 'arbiter-gui' or find Arbiter in your applications menu. Make sure $BIN is on your PATH."
