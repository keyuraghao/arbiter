"""Desktop entry point."""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QGuiApplication
    from PySide6.QtWidgets import QApplication

    QGuiApplication.setHighDpiScaleFactorRoundingPolicy(Qt.HighDpiScaleFactorRoundingPolicy.PassThrough)
    app = QApplication.instance() or QApplication([sys.argv[0], *argv])
    app.setApplicationName("Arbiter")
    app.setOrganizationName("Arbiter")
    app.setDesktopFileName("arbiter")
    from ..core.settings import settings
    from . import icons, theme
    from .main_window import MainWindow

    s = settings()
    theme.apply(app, s.get("display.theme"), s.get("display.font_size"))
    app.setWindowIcon(icons.app_icon())
    win = MainWindow(s)
    win.show()
    files = [a for a in argv if not a.startswith("-") and os.path.exists(a)]
    if files:
        win.open_file(files[0])
    elif "--sim" in argv:
        win.start_capture("sim:?seed=1&level=1")
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
