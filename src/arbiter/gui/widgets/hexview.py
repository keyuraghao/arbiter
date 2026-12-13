"""Bytes pane: offset, hex and ASCII, with the selected field's bytes highlighted. Tabs switch between the frame and the reassembled ISO-TP payload."""

from __future__ import annotations

from PySide6.QtCore import QRectF, QSize, Qt, Signal
from PySide6.QtGui import QColor, QFontMetricsF, QPainter
from PySide6.QtWidgets import QTabBar, QVBoxLayout, QWidget

from .. import theme


class _Canvas(QWidget):
    byte_clicked = Signal(int)

    def __init__(self) -> None:
        super().__init__()
        self.data = b""
        self.hl: tuple[int, int] | None = None
        self.per_row = 16
        self.setMinimumHeight(60)
        self.setMouseTracking(True)
        self.setFont(theme.mono_font(10))

    def set_data(self, data: bytes, hl: tuple[int, int] | None = None) -> None:
        self.data, self.hl = data, hl
        self.updateGeometry()
        self.update()

    def sizeHint(self) -> QSize:
        fm = QFontMetricsF(self.font())
        rows = max(1, (len(self.data) + self.per_row - 1) // self.per_row)
        return QSize(int(fm.horizontalAdvance("0") * 78), int(fm.height() * 1.35 * rows + 16))

    def _geometry(self):
        fm = QFontMetricsF(self.font())
        cw = fm.horizontalAdvance("0")
        lh = fm.height() * 1.35
        return fm, cw, lh, 10 + cw * 6, 10 + cw * 6 + cw * 3 * self.per_row + cw * 2

    def paintEvent(self, _e) -> None:
        t = theme.current()
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.TextAntialiasing)
        p.fillRect(self.rect(), QColor(t.surface))
        fm, cw, lh, hex_x, asc_x = self._geometry()
        p.setFont(self.font())
        for row in range((len(self.data) + self.per_row - 1) // self.per_row):
            y = 8 + row * lh
            p.setPen(QColor(t.muted))
            p.drawText(QRectF(10, y, cw * 5, lh), Qt.AlignmentFlag.AlignVCenter, f"{row * self.per_row:04X}")
            for k in range(self.per_row):
                i = row * self.per_row + k
                if i >= len(self.data):
                    break
                lit = self.hl is not None and self.hl[0] <= i < self.hl[0] + self.hl[1]
                hx = QRectF(hex_x + k * cw * 3 - cw * 0.3, y + 1, cw * 2.6, lh - 2)
                ax = QRectF(asc_x + k * cw, y + 1, cw, lh - 2)
                if lit:
                    p.setPen(Qt.PenStyle.NoPen)
                    p.setBrush(QColor(t.accent))
                    p.drawRoundedRect(hx, 3, 3)
                    p.drawRect(ax)
                b = self.data[i]
                p.setPen(QColor(t.accent_text if lit else (t.text if b else t.muted)))
                p.drawText(hx, Qt.AlignmentFlag.AlignCenter, f"{b:02X}")
                p.setPen(QColor(t.accent_text if lit else t.muted))
                p.drawText(ax, Qt.AlignmentFlag.AlignCenter, chr(b) if 32 <= b < 127 else "·")
        if not self.data:
            p.setPen(QColor(t.muted))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "No payload")

    def mousePressEvent(self, e) -> None:
        fm, cw, lh, hex_x, _ = self._geometry()
        row = int((e.position().y() - 8) // lh)
        k = int((e.position().x() - hex_x + cw * 0.3) // (cw * 3))
        i = row * self.per_row + k
        if 0 <= k < self.per_row and 0 <= i < len(self.data):
            self.byte_clicked.emit(i)


class HexView(QWidget):
    def __init__(self) -> None:
        super().__init__()
        self.tabs = QTabBar()
        self.tabs.setDrawBase(False)
        self.tabs.addTab("Frame")
        self.canvas = _Canvas()
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(2)
        lay.addWidget(self.tabs)
        lay.addWidget(self.canvas, 1)
        self.frame_data = b""
        self.reassembled: bytes | None = None
        self.tabs.currentChanged.connect(lambda _i: self._show(None))

    def set_frame(self, data: bytes, reassembled: bytes | None) -> None:
        self.frame_data, self.reassembled = data, reassembled
        while self.tabs.count() > 1:
            self.tabs.removeTab(1)
        if reassembled:
            self.tabs.addTab(f"Reassembled ({len(reassembled)} bytes)")
        self.tabs.setCurrentIndex(0)
        self._show(None)

    def highlight(self, source: str, offset: int, length: int) -> None:
        want = 1 if source == "reassembled" and self.reassembled else 0
        if self.tabs.currentIndex() != want:
            self.tabs.blockSignals(True)
            self.tabs.setCurrentIndex(want)
            self.tabs.blockSignals(False)
        self._show((offset, length) if offset >= 0 else None)

    def _show(self, hl) -> None:
        data = self.reassembled if self.tabs.currentIndex() == 1 and self.reassembled else self.frame_data
        self.canvas.set_data(data, hl)

    def set_font_size(self, size: int) -> None:
        self.canvas.setFont(theme.mono_font(size))
        self.canvas.update()
