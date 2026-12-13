"""cansniffer, done visually: one row per id, each byte a cell that glows amber when it changes and fades back."""

from __future__ import annotations

from PySide6.QtCore import QModelIndex, QRectF, QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QColor, QFontMetrics, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QHBoxLayout,
    QLabel,
    QMenu,
    QStyledItemDelegate,
    QTableView,
    QVBoxLayout,
    QWidget,
)

from .. import theme
from ..models import SORT_ROLE, BusMapModel


class _ByteDelegate(QStyledItemDelegate):
    def __init__(self, model: BusMapModel) -> None:
        super().__init__()
        self.model = model

    def paint(self, p: QPainter, option, index: QModelIndex) -> None:
        if index.column() != 3:
            super().paint(p, option, index)
            return
        st = index.data(Qt.ItemDataRole.UserRole)
        if st is None:
            return
        t = theme.current()
        p.save()
        p.setClipRect(option.rect)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        font = theme.mono_font(max(8, option.font.pointSize()))
        p.setFont(font)
        fm = p.fontMetrics()
        cw = fm.horizontalAdvance("00") + 8
        r = option.rect
        amber = QColor(t.accent)
        for i, b in enumerate(st.data):
            cell = QRectF(r.left() + 4 + i * (cw + 3), r.top() + 3, cw, r.height() - 6)
            age = self.model.now - st.changed_at[i] if i < len(st.changed_at) and st.byte_changes[i] else 1e9
            glow = max(0.0, 1.0 - age / self.model.fade) if self.model.fade > 0 else 0.0
            if glow > 0:
                c = QColor(amber)
                c.setAlphaF(0.25 + 0.75 * glow)
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(c)
                p.drawRoundedRect(cell, 4, 4)
                p.setPen(QColor(t.accent_text) if glow > 0.45 else QColor(t.text))
            else:
                p.setPen(QColor(t.text) if st.byte_changes[i] else QColor(t.muted))
            p.drawText(cell, Qt.AlignmentFlag.AlignCenter, f"{b:02X}")
        p.restore()


class BusMapPanel(QWidget):
    filter_id = Signal(str)
    plot_byte = Signal(str, int, int)  # id, first byte, width in bytes (negative: little-endian)
    infer_id = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.model = BusMapModel(self)  # Qt parent: destroyed after the proxy that reads it
        self.view = QTableView()
        self.proxy = QSortFilterProxyModel(self)
        self.proxy.setSourceModel(self.model)
        self.proxy.setSortRole(SORT_ROLE)
        self.view.setModel(self.proxy)
        self.view.setSortingEnabled(True)
        self.view.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.view.setItemDelegate(_ByteDelegate(self.model))
        self.view.verticalHeader().hide()
        self.view.setShowGrid(False)
        self.view.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.view.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.view.verticalHeader().setDefaultSectionSize(26)
        h = self.view.horizontalHeader()
        h.setStretchLastSection(True)
        cell = QFontMetrics(theme.mono_font(10)).horizontalAdvance("00") + 11
        for c, w in ((0, 74), (1, 62), (2, 76), (3, 8 * cell + 12), (4, 64)):
            self.view.setColumnWidth(c, w)
        self.view.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.view.customContextMenuRequested.connect(self._menu)
        self.view.doubleClicked.connect(lambda ix: self.filter_id.emit(ix.data(Qt.ItemDataRole.UserRole).id_str))
        self.static = QCheckBox("Hide unchanging ids")
        self.static.toggled.connect(self._toggle_static)
        self.summary = QLabel()
        self.summary.setProperty("role", "muted")
        top = QHBoxLayout()
        top.addWidget(self.static)
        top.addStretch(1)
        top.addWidget(self.summary)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(6, 6, 6, 6)
        lay.addLayout(top)
        lay.addWidget(self.view)

    def _toggle_static(self, on: bool) -> None:
        self.model.hide_static = on
        self.model.relayout()

    def _menu(self, pos) -> None:
        ix = self.view.indexAt(pos)
        if not ix.isValid():
            return
        st = ix.data(Qt.ItemDataRole.UserRole)
        m = QMenu(self)
        m.addAction(f"Filter on 0x{st.id_str}", lambda: self.filter_id.emit(st.id_str))
        m.addAction(f"Infer fields of 0x{st.id_str}", lambda: self.infer_id.emit(st.id_str))
        sub = m.addMenu("Plot byte")
        for i in range(len(st.data)):
            sub.addAction(
                f"Byte {i}" + (f"  ({st.byte_changes[i]} changes)" if st.byte_changes[i] else ""),
                lambda i=i: self.plot_byte.emit(st.id_str, i, 1),
            )
        sub16 = m.addMenu("Plot 16-bit value")
        for i in range(len(st.data) - 1):
            sub16.addAction(f"Bytes {i}-{i + 1} big-endian", lambda i=i: self.plot_byte.emit(st.id_str, i, 2))
            sub16.addAction(f"Bytes {i}-{i + 1} little-endian", lambda i=i: self.plot_byte.emit(st.id_str, i, -2))
        m.exec(self.view.viewport().mapToGlobal(pos))

    def tick(self) -> None:
        self.model.relayout()
        self.summary.setText(f"{len(self.model.map.ids)} ids, {self.model.map.total} frames")
