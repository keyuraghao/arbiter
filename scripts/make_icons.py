"""Render the app logo into the icon bundles PyInstaller embeds in the executables.

    uv run --with pillow python scripts/make_icons.py

Writes packaging/arbiter.ico (Windows .exe) and packaging/arbiter.icns (macOS .app). The PNG icons under
src/arbiter/resources come from scripts/make_screenshots.py. Pillow is only needed here, never at runtime.
"""

from __future__ import annotations

import io
import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from PIL import Image
from PySide6.QtCore import QBuffer, QIODevice, QSize
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from arbiter.gui.icons import _Engine, _logo

ICO_SIZES = (16, 24, 32, 48, 64, 128, 256)
ICNS_SIZES = (16, 32, 64, 128, 256, 512, 1024)


def render(size: int) -> Image.Image:
    pm = _Engine(_logo).pixmap(QSize(size, size), QIcon.Mode.Normal, QIcon.State.Off)
    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    pm.toImage().save(buf, "PNG")
    return Image.open(io.BytesIO(bytes(buf.data()))).convert("RGBA")


def main() -> None:
    _app = QApplication.instance() or QApplication([])
    ico = [render(s) for s in ICO_SIZES]
    ico[-1].save(
        ROOT / "packaging" / "arbiter.ico", format="ICO", sizes=[(s, s) for s in ICO_SIZES], append_images=ico[:-1]
    )
    icns = [render(s) for s in ICNS_SIZES]
    icns[-1].save(ROOT / "packaging" / "arbiter.icns", format="ICNS", append_images=icns[:-1])
    print("wrote packaging/arbiter.ico and packaging/arbiter.icns")


if __name__ == "__main__":
    main()
