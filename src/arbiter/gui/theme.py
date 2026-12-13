"""Visual language: an instrument-panel look. Graphite (dark) and Paper (light)."""

from __future__ import annotations

from dataclasses import dataclass

from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication


@dataclass(frozen=True)
class Theme:
    name: str
    bg: str
    surface: str
    raised: str
    border: str
    text: str
    muted: str
    accent: str  # amber: changes, selection, active state
    accent_text: str
    ok: str
    warn: str
    err: str
    uds: str
    obd: str
    isotp: str
    j1939: str
    dbc: str
    custom: str
    tx: str
    grid: str


GRAPHITE = Theme(
    "graphite",
    bg="#111315",
    surface="#16191c",
    raised="#1d2125",
    border="#2a2f35",
    text="#d8dce1",
    muted="#7f8893",
    accent="#f0a63a",
    accent_text="#1a1206",
    ok="#7fbf86",
    warn="#e8b84a",
    err="#e2675f",
    uds="#c28fe0",
    obd="#5fc6c4",
    isotp="#86b97a",
    j1939="#d9a45a",
    dbc="#6fa3e8",
    custom="#e07fae",
    tx="#f0a63a",
    grid="#23282d",
)
PAPER = Theme(
    "paper",
    bg="#f4f3ef",
    surface="#fbfaf7",
    raised="#ffffff",
    border="#d8d5cd",
    text="#1c1f23",
    muted="#6b6f76",
    accent="#c26a00",
    accent_text="#ffffff",
    ok="#3f8a4a",
    warn="#a87300",
    err="#c23b32",
    uds="#8a4fb3",
    obd="#1f8a87",
    isotp="#4f8a3f",
    j1939="#9a6a1f",
    dbc="#2f6fc0",
    custom="#b0457a",
    tx="#c26a00",
    grid="#e6e3dc",
)
THEMES = {"graphite": GRAPHITE, "paper": PAPER}


def current() -> Theme:
    app = QApplication.instance()
    name = app.property("arbiter_theme") if app else None
    return THEMES.get(name or "graphite", GRAPHITE)


def protocol_color(proto: str, t: Theme | None = None) -> QColor | None:
    t = t or current()
    m = {
        "UDS": t.uds,
        "OBD-II": t.obd,
        "ISO-TP": t.isotp,
        "J1939": t.j1939,
        "CANopen": t.j1939,
        "DBC": t.dbc,
        "CAN ERR": t.err,
    }
    if proto in m:
        return QColor(m[proto])
    if proto not in ("CAN", "CAN FD"):
        return QColor(t.custom)
    return None


def mono_font(size: int) -> QFont:
    for family in (
        "JetBrains Mono",
        "Cascadia Mono",
        "SF Mono",
        "Menlo",
        "Consolas",
        "DejaVu Sans Mono",
        "Liberation Mono",
    ):
        if family in QFontDatabase.families():
            f = QFont(family, size)
            f.setStyleHint(QFont.StyleHint.Monospace)
            return f
    f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
    f.setPointSize(size)
    return f


def apply(app: QApplication, name: str, font_size: int = 10) -> Theme:
    t = THEMES.get(name, GRAPHITE)
    app.setProperty("arbiter_theme", t.name)
    app.setStyle("Fusion")
    pal = QPalette()
    roles = {
        QPalette.ColorRole.Window: t.bg,
        QPalette.ColorRole.WindowText: t.text,
        QPalette.ColorRole.Base: t.surface,
        QPalette.ColorRole.AlternateBase: t.raised,
        QPalette.ColorRole.Text: t.text,
        QPalette.ColorRole.Button: t.raised,
        QPalette.ColorRole.ButtonText: t.text,
        QPalette.ColorRole.Highlight: t.accent,
        QPalette.ColorRole.HighlightedText: t.accent_text,
        QPalette.ColorRole.ToolTipBase: t.raised,
        QPalette.ColorRole.ToolTipText: t.text,
        QPalette.ColorRole.PlaceholderText: t.muted,
        QPalette.ColorRole.Link: t.accent,
        QPalette.ColorRole.Mid: t.border,
        QPalette.ColorRole.Dark: t.bg,
        QPalette.ColorRole.Light: t.raised,
    }
    for role, color in roles.items():
        pal.setColor(role, QColor(color))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Text, QColor(t.muted))
    pal.setColor(QPalette.ColorGroup.Disabled, QPalette.ColorRole.ButtonText, QColor(t.muted))
    app.setPalette(pal)
    base = app.font()
    base.setPointSize(font_size)
    app.setFont(base)
    app.setStyleSheet(stylesheet(t))
    return t


def stylesheet(t: Theme) -> str:
    return f"""
QMainWindow, QDialog {{ background: {t.bg}; }}
QWidget {{ color: {t.text}; }}
QToolTip {{ background: {t.raised}; color: {t.text}; border: 1px solid {t.border}; padding: 6px 8px; border-radius: 6px; }}
QToolBar {{ background: {t.bg}; border: none; border-bottom: 1px solid {t.border}; spacing: 2px; padding: 4px 6px; }}
QToolBar::separator {{ background: {t.border}; width: 1px; margin: 6px 6px; }}
QToolButton {{ background: transparent; border: 1px solid transparent; border-radius: 7px; padding: 5px; }}
QToolButton:hover {{ background: {t.raised}; border-color: {t.border}; }}
QToolButton:pressed, QToolButton:checked {{ background: {t.raised}; border-color: {t.accent}; }}
QToolButton:disabled {{ opacity: 0.4; }}
QMenuBar {{ background: {t.bg}; border-bottom: 1px solid {t.border}; padding: 2px 4px; }}
QMenuBar::item {{ padding: 5px 10px; border-radius: 6px; background: transparent; }}
QMenuBar::item:selected {{ background: {t.raised}; }}
QMenu {{ background: {t.raised}; border: 1px solid {t.border}; border-radius: 8px; padding: 5px; }}
QMenu::item {{ padding: 6px 26px 6px 14px; border-radius: 5px; }}
QMenu::item:selected {{ background: {t.accent}; color: {t.accent_text}; }}
QMenu::separator {{ height: 1px; background: {t.border}; margin: 5px 8px; }}
QLineEdit, QComboBox, QSpinBox, QDoubleSpinBox, QPlainTextEdit, QTextEdit {{
    background: {t.surface}; border: 1px solid {t.border}; border-radius: 7px; padding: 5px 8px; selection-background-color: {t.accent};
    selection-color: {t.accent_text}; }}
QLineEdit:focus, QComboBox:focus, QSpinBox:focus, QDoubleSpinBox:focus, QPlainTextEdit:focus {{ border-color: {t.accent}; }}
QLineEdit[state="ok"] {{ border-color: {t.ok}; }}
QLineEdit[state="bad"] {{ border-color: {t.err}; background: {QColor(t.err).darker(400).name() if t.name == "graphite" else "#fbeceb"}; }}
QComboBox::drop-down {{ border: none; width: 22px; }}
QComboBox QAbstractItemView {{ background: {t.raised}; border: 1px solid {t.border}; selection-background-color: {t.accent}; selection-color: {t.accent_text}; }}
QPushButton {{ background: {t.raised}; border: 1px solid {t.border}; border-radius: 7px; padding: 6px 14px; }}
QPushButton:hover {{ border-color: {t.muted}; }}
QPushButton:pressed {{ background: {t.surface}; }}
QPushButton[primary="true"] {{ background: {t.accent}; color: {t.accent_text}; border-color: {t.accent}; font-weight: 600; }}
QPushButton[danger="true"] {{ background: {t.err}; color: #ffffff; border-color: {t.err}; font-weight: 600; }}
QPushButton:disabled {{ color: {t.muted}; border-color: {t.border}; }}
QCheckBox::indicator {{ width: 16px; height: 16px; border: 1px solid {t.border}; border-radius: 4px; background: {t.surface}; }}
QCheckBox::indicator:checked {{ background: {t.accent}; border-color: {t.accent}; }}
QTableView, QTreeView, QTreeWidget, QListWidget {{ background: {t.surface}; alternate-background-color: {t.raised}; border: 1px solid {t.border};
    border-radius: 8px; gridline-color: {t.grid}; selection-background-color: {t.accent}; selection-color: {t.accent_text}; outline: 0; }}
QTableView::item, QTreeView::item {{ padding: 1px 4px; border: none; }}
QListWidget::item {{ padding: 6px 8px; border-radius: 5px; }}
QTreeView {{ show-decoration-selected: 1; }}
QTreeView::item:selected, QTableView::item:selected {{ background: {t.accent}; color: {t.accent_text}; }}
QTreeView::item:hover {{ background: {t.raised}; }}
QListWidget::item:selected {{ background: {t.accent}; color: {t.accent_text}; }}
QHeaderView::section {{ background: {t.bg}; color: {t.muted}; border: none; border-bottom: 1px solid {t.border}; border-right: 1px solid {t.grid};
    padding: 5px 8px; font-weight: 600; }}
QHeaderView {{ background: {t.bg}; }}
QTableCornerButton::section {{ background: {t.bg}; border: none; }}
QSplitter::handle {{ background: {t.bg}; }}
QSplitter::handle:horizontal {{ width: 6px; }}
QSplitter::handle:vertical {{ height: 6px; }}
QSplitter::handle:hover {{ background: {t.border}; }}
QScrollBar:vertical {{ background: transparent; width: 11px; margin: 2px; }}
QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 2px; }}
QScrollBar::handle {{ background: {t.border}; border-radius: 4px; min-height: 28px; min-width: 28px; }}
QScrollBar::handle:hover {{ background: {t.muted}; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QScrollBar::add-page, QScrollBar::sub-page {{ background: transparent; }}
QDockWidget {{ titlebar-close-icon: none; color: {t.muted}; }}
QDockWidget::title {{ background: {t.bg}; padding: 6px 10px; border-bottom: 1px solid {t.border}; text-align: left; }}
QTabWidget::pane {{ border: 1px solid {t.border}; border-radius: 8px; top: -1px; }}
QTabBar::tab {{ background: transparent; color: {t.muted}; padding: 6px 12px; border: none; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {t.text}; border-bottom-color: {t.accent}; }}
QTabBar::tab:hover {{ color: {t.text}; }}
QStatusBar {{ background: {t.bg}; border-top: 1px solid {t.border}; color: {t.muted}; }}
QStatusBar QLabel {{ color: {t.muted}; padding: 0 6px; }}
QProgressBar {{ background: {t.surface}; border: 1px solid {t.border}; border-radius: 5px; height: 8px; text-align: center; color: transparent; }}
QProgressBar::chunk {{ background: {t.accent}; border-radius: 4px; }}
QGroupBox {{ border: 1px solid {t.border}; border-radius: 8px; margin-top: 14px; padding-top: 8px; }}
QGroupBox::title {{ subcontrol-origin: margin; left: 10px; padding: 0 4px; color: {t.muted}; }}
QLabel[role="title"] {{ font-size: 15pt; font-weight: 600; }}
QLabel[role="muted"] {{ color: {t.muted}; }}
QLabel[role="pill"] {{ background: {t.raised}; border: 1px solid {t.border}; border-radius: 9px; padding: 1px 8px; }}
QLabel[role="armed"] {{ background: {t.err}; color: #ffffff; border-radius: 9px; padding: 1px 8px; font-weight: 600; }}
"""
