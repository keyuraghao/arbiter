"""Qt models over the capture store. Rows are resolved lazily so a million frames cost nothing until they scroll into view."""

from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor

from ..core.analysis.stats import BusMap, IdStats
from ..core.capture import CaptureStore
from . import theme

COLUMNS = ["No.", "Time", "Interface", "ID", "Proto", "DLC", "Data", "Info"]
C_NO, C_TIME, C_CH, C_ID, C_PROTO, C_DLC, C_DATA, C_INFO = range(8)


class PacketModel(QAbstractTableModel):
    def __init__(self, store: CaptureStore, parent=None) -> None:
        super().__init__(parent)
        self.store = store
        self._rows = 0
        self._generation = store.generation
        self.time_format = "relative"
        self.colorize = True
        self.notes: dict[int, str] = {}
        self._first_ts: float | None = None
        self._mono = None

    def set_store(self, store: CaptureStore) -> None:
        self.beginResetModel()
        self.store = store
        self._rows = self._count()
        self._generation = store.generation
        self._first_ts = None
        self.notes = {}
        self.endResetModel()

    def set_mono(self, font) -> None:
        self._mono = font
        self.layoutChanged.emit()

    def _count(self) -> int:
        with self.store.lock:
            return len(self.store.view) if self.store.view is not None else self.store.count

    def refresh(self) -> int:
        """Pull new frames from the store. Called by the UI timer; returns how many rows were added."""
        with self.store.lock:
            gen = self.store.generation
            n = len(self.store.view) if self.store.view is not None else self.store.count
        if gen != self._generation or n < self._rows:
            self.beginResetModel()
            self._rows, self._generation = n, gen
            self.endResetModel()
            return 0
        added = n - self._rows
        if added > 0:
            self.beginInsertRows(QModelIndex(), self._rows, n - 1)
            self._rows = n
            self.endInsertRows()
        return added

    def abs_index(self, row: int) -> int:
        with self.store.lock:
            if self.store.view is not None:
                return self.store.view[row]
            return self.store.base + row

    def row_of(self, abs_index: int) -> int | None:
        with self.store.lock:
            if self.store.view is not None:
                import bisect

                k = bisect.bisect_left(self.store.view, abs_index)
                return k if k < len(self.store.view) and self.store.view[k] == abs_index else None
            r = abs_index - self.store.base
            return r if 0 <= r < self._rows else None

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else self._rows

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return COLUMNS[section]
        return None

    def _time(self, idx: int, f) -> str:
        if self.time_format == "absolute":
            return time.strftime("%H:%M:%S", time.localtime(f.timestamp)) + f".{int((f.timestamp % 1) * 1e6):06d}"
        if self.time_format == "delta_same_id":
            p = self.store.engine.periods.get(idx)
            return f"{p / 1000:.6f}" if p is not None else "0.000000"
        if self.time_format == "delta":
            prev = idx - 1
            if prev >= self.store.base:
                return f"{f.timestamp - self.store.frames[prev - self.store.base].timestamp:.6f}"
            return "0.000000"
        if self._first_ts is None and self.store.frames:
            self._first_ts = self.store.frames[0].timestamp
        return f"{f.timestamp - (self._first_ts or f.timestamp):.6f}"

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        try:
            idx = self.abs_index(index.row())
            f, proto, info = self.store.summary(idx)
        except IndexError:
            return None
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            if col == C_NO:
                return str(idx + 1)
            if col == C_TIME:
                return self._time(idx, f)
            if col == C_CH:
                return ("TX " if f.tx else "") + f.channel
            if col == C_ID:
                return f.id_str()
            if col == C_PROTO:
                return proto
            if col == C_DLC:
                return str(f.dlc)
            if col == C_DATA:
                return f.data_hex() if not f.remote else "remote request"
            if col == C_INFO:
                note = self.notes.get(idx)
                return f"[note] {note}  |  {info}" if note else info
        elif role == Qt.ItemDataRole.ForegroundRole:
            t = theme.current()
            if col == C_PROTO and self.colorize:
                c = theme.protocol_color(proto, t)
                if c is not None:
                    return QBrush(c)
            if col == C_CH and f.tx:
                return QBrush(QColor(t.tx))
            if f.label == "T":
                return QBrush(QColor(t.err))
            if col in (C_NO, C_TIME, C_CH, C_DLC):
                return QBrush(QColor(t.muted))
        elif role == Qt.ItemDataRole.BackgroundRole and self.colorize:
            t = theme.current()
            if proto == "CAN ERR" or "NRC" in info:
                c = QColor(t.err)
                c.setAlpha(38)
                return QBrush(c)
            if idx in self.notes:
                c = QColor(t.accent)
                c.setAlpha(34)
                return QBrush(c)
        elif role == Qt.ItemDataRole.FontRole and col in (C_ID, C_DATA, C_TIME, C_NO) and self._mono is not None:
            return self._mono
        elif role == Qt.ItemDataRole.TextAlignmentRole and col in (C_NO, C_DLC):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        elif role == Qt.ItemDataRole.ToolTipRole and col == C_INFO:
            return info if idx not in self.notes else f"Note: {self.notes[idx]}\n{info}"
        return None


BM_COLUMNS = ["ID", "Count", "Period ms", "Data", "Changes"]
SORT_ROLE = int(Qt.ItemDataRole.UserRole) + 1


class BusMapModel(QAbstractTableModel):
    """One row per id; data cells are painted by BusMapDelegate with fading change highlights."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.map = BusMap()
        self.rows: list[IdStats] = []
        self.hide_static = False
        self.now = 0.0
        self.fade = 1.5

    def reset(self) -> None:
        self.beginResetModel()
        self.map = BusMap()
        self.rows = []
        self.endResetModel()

    def feed(self, frames) -> None:
        for f in frames:
            if not f.error:
                self.map.add(f)
        self.now = self.map.last

    def relayout(self) -> None:
        rows = [s for s in self.map.sorted() if not self.hide_static or any(s.byte_changes)]
        if [id(r) for r in rows] != [id(r) for r in self.rows]:
            self.beginResetModel()
            self.rows = rows
            self.endResetModel()
        elif rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(rows) - 1, len(BM_COLUMNS) - 1))

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(BM_COLUMNS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal and role == Qt.ItemDataRole.DisplayRole:
            return BM_COLUMNS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or index.row() >= len(self.rows):
            return None
        s = self.rows[index.row()]
        col = index.column()
        if role == Qt.ItemDataRole.DisplayRole:
            return [
                s.id_str,
                str(s.count),
                f"{s.period * 1000:.1f}",
                s.data.hex(" ").upper(),
                str(sum(s.byte_changes)),
            ][col]
        if role == Qt.ItemDataRole.UserRole:
            return s
        if role == SORT_ROLE:
            # Qt compares sort keys in C++: they must be plain numbers or strings, never Python tuples or bytes.
            if col == 0:
                return (1 << 32 if s.extended else 0) + s.can_id
            if col == 1:
                return s.count
            if col == 2:
                return float(s.period)
            if col == 3:
                return s.data.hex()
            return sum(s.byte_changes)
        if role == Qt.ItemDataRole.TextAlignmentRole and col in (1, 2, 4):
            return int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        return None
