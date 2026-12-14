"""Qt models over the capture store. Rows are resolved lazily so a million frames cost nothing until they scroll into view."""

from __future__ import annotations

import time
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import QTableWidgetItem

from ..core.analysis.stats import BusMap, IdStats
from ..core.capture import CaptureStore
from . import theme


def sort_key(v: Any) -> tuple:
    """Numbers before text, numbers compared as numbers, so a header click never sorts 10 before 9."""
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return (0, v, "")
    return (1, 0, str(v))


class SortItem(QTableWidgetItem):
    """A QTableWidget cell that sorts by a key rather than by its display text."""

    def __init__(self, value: Any, key: Any = None) -> None:
        super().__init__()
        self.setData(Qt.ItemDataRole.DisplayRole, value)
        self.key = sort_key(value if key is None else key)

    def set_value(self, value: Any, key: Any = None) -> None:
        self.key = sort_key(value if key is None else key)
        self.setData(Qt.ItemDataRole.DisplayRole, value)

    def __lt__(self, other: QTableWidgetItem) -> bool:
        return self.key < getattr(other, "key", sort_key(other.text()))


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
        # Sorting. Column No. needs no keys: ascending is the store's order and descending is its mirror.
        # Any other column keeps one key per row and a permutation, `_order[display row] = natural row`.
        self.sort_column = C_NO
        self.sort_descending = False
        self._keys: list[Any] = []
        self._order: list[int] | None = None
        self._inv: list[int] = []

    def set_store(self, store: CaptureStore) -> None:
        self.beginResetModel()
        self.store = store
        self._rows = self._count()
        self._generation = store.generation
        self._first_ts = None
        self.notes = {}
        self._rebuild_order()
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
            self._rebuild_order()
            self.endResetModel()
            return 0
        added = n - self._rows
        if added <= 0:
            return 0
        old = self._rows
        if self._order is None:
            first = 0 if self.sort_descending else old  # newest frames go on top when No. is descending
            self.beginInsertRows(QModelIndex(), first, first + added - 1)
            self._rows = n
            self.endInsertRows()
            return added
        # Keyed sort: append the new rows at the end, then move everything into place in one layout change.
        with self.store.lock:
            self._keys.extend(self._key(self._abs_natural(k)) for k in range(old, n))
        self.beginInsertRows(QModelIndex(), old, n - 1)
        self._rows = n
        self._order.extend(range(old, n))
        self._inv.extend(range(old, n))
        self.endInsertRows()
        self._relayout(self._sort_order)
        return added

    @property
    def newest_at_top(self) -> bool:
        """True when live frames appear at the top of the list, so autoscroll should follow the top."""
        return self._order is None and self.sort_descending

    # ---- sorting -------------------------------------------------------
    def sort(self, column: int, order: Qt.SortOrder = Qt.SortOrder.AscendingOrder) -> None:
        desc = order == Qt.SortOrder.DescendingOrder
        if (column, desc) == (self.sort_column, self.sort_descending) and self._keyed() == (self._order is not None):
            return
        self.sort_column, self.sort_descending = column, desc
        self._relayout(self._rebuild_order)

    def resort(self) -> None:
        """Recompute the order after something that changes the keys, such as the time format."""
        self._relayout(self._rebuild_order)

    def _keyed(self) -> bool:
        if self.sort_column == C_NO:
            return False
        if self.sort_column == C_TIME:
            return self.time_format not in ("relative", "absolute") or not self.store.monotonic
        return True

    def _relayout(self, change) -> None:
        """Run `change` inside a layout change, keeping selection and current row on the same frames."""
        self.layoutAboutToBeChanged.emit()
        persistent = self.persistentIndexList()
        naturals = [self._natural(ix.row()) for ix in persistent]
        change()
        self.changePersistentIndexList(
            persistent, [self.index(self._display(k), ix.column()) for ix, k in zip(persistent, naturals, strict=True)]
        )
        self.layoutChanged.emit()

    def _rebuild_order(self) -> None:
        if not self._keyed():
            self._keys, self._order, self._inv = [], None, []
            return
        with self.store.lock:
            self._keys = [self._key(self._abs_natural(k)) for k in range(self._rows)]
        self._order = list(range(self._rows))
        self._sort_order()

    def _sort_order(self) -> None:
        # Python's sort is stable, also with reverse=True, so equal keys stay in capture order.
        assert self._order is not None
        self._order.sort(key=self._keys.__getitem__, reverse=self.sort_descending)
        self._inv = [0] * len(self._order)
        for d, k in enumerate(self._order):
            self._inv[k] = d

    def _key(self, idx: int) -> Any:
        f, proto, info = self.store.summary(idx)
        col = self.sort_column
        if col == C_TIME:
            if self.time_format in ("delta", "delta_same_id"):
                return float(self._time(idx, f))
            return f.timestamp
        if col == C_CH:
            return ("TX " if f.tx else "") + f.channel
        if col == C_ID:
            return (f.extended, f.arbitration_id)
        if col == C_PROTO:
            return proto
        if col == C_DLC:
            return f.dlc
        if col == C_DATA:
            return (f.remote, f.data)
        return info

    def _natural(self, row: int) -> int:
        """Display row to its position in capture (or filtered) order."""
        if self._order is not None:
            return self._order[row]
        return self._rows - 1 - row if self.sort_descending else row

    def _display(self, natural: int) -> int:
        if self._order is not None:
            return self._inv[natural]
        return self._rows - 1 - natural if self.sort_descending else natural

    def _abs_natural(self, natural: int) -> int:
        if self.store.view is not None:
            return self.store.view[natural]
        return self.store.base + natural

    def abs_index(self, row: int) -> int:
        with self.store.lock:
            return self._abs_natural(self._natural(row))

    def row_of(self, abs_index: int) -> int | None:
        with self.store.lock:
            if self.store.view is not None:
                import bisect

                k = bisect.bisect_left(self.store.view, abs_index)
                if k < len(self.store.view) and self.store.view[k] == abs_index and k < self._rows:
                    return self._display(k)
                return None
            r = abs_index - self.store.base
            return self._display(r) if 0 <= r < self._rows else None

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
