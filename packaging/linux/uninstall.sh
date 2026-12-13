#!/usr/bin/env bash
set -euo pipefail
DATA="${XDG_DATA_HOME:-$HOME/.local/share}"
rm -rf "$DATA/arbiter" "$HOME/.local/bin/arbiter" "$HOME/.local/bin/arbiter-gui" "$DATA/applications/arbiter.desktop" "$DATA/icons/hicolor/256x256/apps/arbiter.png"
echo "Arbiter removed. Settings remain in ${XDG_CONFIG_HOME:-$HOME/.config}/arbiter."
