#!/usr/bin/env bash
set -euo pipefail
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
rm -rf "$DATA/arbiter" "$HOME/.local/bin/arbiter" "$HOME/.local/bin/arbiter-gui" "$DATA/applications/arbiter.desktop"
rm -f "$DATA"/icons/hicolor/*/apps/arbiter.png
command -v gtk-update-icon-cache >/dev/null && gtk-update-icon-cache -f -t -q "$DATA/icons/hicolor" 2>/dev/null || true
command -v update-desktop-database >/dev/null && update-desktop-database -q "$DATA/applications" 2>/dev/null || true
echo "Arbiter removed. Settings remain in ${XDG_CONFIG_HOME:-$HOME/.config}/arbiter."
