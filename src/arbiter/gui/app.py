"""Desktop entry point."""

from __future__ import annotations

import os
import sys


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--version" in argv or "-V" in argv:
        from .. import __version__

        print(f"arbiter-gui {__version__}")
        return 0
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
    _install_crash_handler()
    win = MainWindow(s)
    win.show()
    files = [a for a in argv if not a.startswith("-") and os.path.exists(a)]
    if files:
        win.open_file(files[0])
    elif "--sim" in argv:
        win.start_capture("sim:?seed=1&level=1")
    return app.exec()


def _install_crash_handler() -> None:
    """An unexpected error shows a dialog and is written to crash.log instead of silently killing the window."""
    import traceback

    from PySide6.QtWidgets import QApplication, QMessageBox

    from ..core.settings import config_dir

    def hook(exc_type, exc, tb) -> None:
        text = "".join(traceback.format_exception(exc_type, exc, tb))
        log = config_dir() / "crash.log"
        try:
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("a", encoding="utf-8") as fh:
                fh.write(text + "\n")
        except OSError:
            pass
        sys.__stderr__.write(text) if sys.__stderr__ else None
        if QApplication.instance() is not None and os.environ.get("QT_QPA_PLATFORM") != "offscreen":
            box = QMessageBox(
                QMessageBox.Icon.Critical,
                "Arbiter hit an error",
                f"{exc_type.__name__}: {exc}\n\nThe window keeps running. Details were written to {log}.",
            )
            box.setDetailedText(text)
            box.exec()

    sys.excepthook = hook


if __name__ == "__main__":
    sys.exit(main())
