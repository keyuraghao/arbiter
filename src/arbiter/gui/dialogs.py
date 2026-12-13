"""Dialogs: capture source, settings (live), protocol builder, replay, analysis results."""

from __future__ import annotations

import json
import os
import sys
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QDoubleSpinBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from ..core.dissect import custom
from ..core.frame import Frame
from ..core.settings import GROUP_TITLES, SCHEMA, Option, Settings
from ..core.sources import SourceError, list_sources, open_source
from . import theme


def _title(text: str, sub: str = "") -> QWidget:
    w = QWidget()
    lay = QVBoxLayout(w)
    lay.setContentsMargins(0, 0, 0, 6)
    t = QLabel(text)
    t.setProperty("role", "title")
    lay.addWidget(t)
    if sub:
        s = QLabel(sub)
        s.setProperty("role", "muted")
        s.setWordWrap(True)
        lay.addWidget(s)
    return w


# ---------------------------------------------------------------------------- capture
class CaptureDialog(QDialog):
    def __init__(self, parent: QWidget | None, settings: Settings) -> None:
        super().__init__(parent)
        self.setWindowTitle("Start capture")
        self.resize(620, 460)
        self.list = QListWidget()
        for s in list_sources():
            it = QListWidgetItem(f"{s['name']}    {s['state']}" + ("    virtual" if s["virtual"] else ""))
            it.setData(Qt.ItemDataRole.UserRole, s["uri"])
            self.list.addItem(it)
        self.uri = QLineEdit()
        self.uri.setPlaceholderText(
            "can0, slcan:/dev/ttyACM0?bitrate=500000, socketcand:host:29536/can0, pythoncan:pcan:PCAN_USBBUS1, file:log.asc?speed=1"
        )
        self.list.currentItemChanged.connect(lambda it, _p: it and self.uri.setText(it.data(Qt.ItemDataRole.UserRole)))
        self.list.itemDoubleClicked.connect(lambda _it: self.accept())
        if self.list.count():
            self.list.setCurrentRow(self.list.count() - 1)
        self.cfilter = QLineEdit(settings.get("capture.capture_filter"))
        self.cfilter.setPlaceholderText("+7E0/7F0 -100   (hex id/mask, empty keeps everything)")
        self.error = QLabel()
        self.error.setStyleSheet(f"color: {theme.current().err}")
        form = QFormLayout()
        form.addRow("Source", self.uri)
        form.addRow("Capture filter", self.cfilter)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Cancel)
        start = bb.addButton("Start", QDialogButtonBox.ButtonRole.AcceptRole)
        start.setProperty("primary", True)
        bb.accepted.connect(self._check)
        bb.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addWidget(
            _title("Capture", "Pick an interface or type any source URI. The virtual vehicle needs no hardware.")
        )
        lay.addWidget(self.list, 1)
        lay.addLayout(form)
        lay.addWidget(self.error)
        lay.addWidget(bb)

    def _check(self) -> None:
        from ..core.capture import CaptureFilter

        try:
            open_source(self.uri.text())
            CaptureFilter(self.cfilter.text())
        except (SourceError, ValueError) as exc:
            self.error.setText(str(exc))
            return
        self.accept()


# ---------------------------------------------------------------------------- settings
class SettingsDialog(QDialog):
    """Generated from the settings schema. Every control applies immediately; an invalid value is shown inline and not applied."""

    def __init__(self, parent: QWidget | None, settings: Settings) -> None:
        super().__init__(parent)
        self.settings = settings
        self.setWindowTitle("Settings")
        self.resize(820, 560)
        self.widgets: dict[str, tuple[QWidget, QLabel]] = {}
        self.nav = QListWidget()
        self.nav.setFixedWidth(170)
        self.pages = QStackedWidget()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search settings")
        self.search.textChanged.connect(self._search)
        groups: dict[str, list[Option]] = {}
        for o in SCHEMA:
            groups.setdefault(o.group, []).append(o)
        self.rows: dict[str, list[QWidget]] = {}
        for g, opts in groups.items():
            self.nav.addItem(GROUP_TITLES.get(g, g))
            page = QWidget()
            pl = QVBoxLayout(page)
            pl.setContentsMargins(18, 8, 18, 8)
            pl.addWidget(_title(GROUP_TITLES.get(g, g)))
            grid = QGridLayout()
            grid.setVerticalSpacing(4)
            grid.setColumnStretch(1, 1)
            r = 0
            for o in opts:
                lab = QLabel(o.label)
                w = self._editor(o)
                err = QLabel()
                err.setStyleSheet(f"color: {theme.current().err}")
                hlp = QLabel(o.help + ("" if o.live else "  Applies to the next capture."))
                hlp.setProperty("role", "muted")
                hlp.setWordWrap(True)
                grid.addWidget(lab, r, 0, Qt.AlignmentFlag.AlignTop)
                grid.addWidget(w, r, 1)
                grid.addWidget(hlp, r + 1, 1)
                grid.addWidget(err, r + 2, 1)
                self.rows[o.key] = [lab, w, hlp, err]
                self.widgets[o.key] = (w, err)
                r += 3
            pl.addLayout(grid)
            pl.addStretch(1)
            reset = QPushButton(f"Reset {GROUP_TITLES.get(g, g)} to defaults")
            reset.clicked.connect(lambda _c=False, opts=opts: self._reset(opts))
            pl.addWidget(reset, 0, Qt.AlignmentFlag.AlignLeft)
            self.pages.addWidget(page)
        self.nav.currentRowChanged.connect(self.pages.setCurrentIndex)
        self.nav.setCurrentRow(0)
        path = QLabel(f"Saved automatically to {settings.path}")
        path.setProperty("role", "muted")
        close = QPushButton("Done")
        close.setProperty("primary", True)
        close.clicked.connect(self.accept)
        left = QVBoxLayout()
        left.addWidget(self.search)
        left.addWidget(self.nav, 1)
        body = QHBoxLayout()
        body.addLayout(left)
        body.addWidget(self.pages, 1)
        foot = QHBoxLayout()
        foot.addWidget(path, 1)
        foot.addWidget(close)
        lay = QVBoxLayout(self)
        lay.addLayout(body, 1)
        lay.addLayout(foot)
        self._unsub = settings.subscribe(lambda k, v: QTimer.singleShot(0, lambda: self._external(k)))

    def done(self, r: int) -> None:
        self._unsub()
        super().done(r)

    def _apply(self, key: str, value: Any) -> None:
        w, err = self.widgets[key]
        try:
            self.settings.set(key, value)
            err.setText("")
        except (ValueError, TypeError) as exc:
            err.setText(str(exc))

    def _editor(self, o: Option) -> QWidget:
        v = self.settings.get(o.key)
        if o.kind == "bool":
            w = QCheckBox()
            w.setChecked(bool(v))
            w.toggled.connect(lambda on, k=o.key: self._apply(k, on))
        elif o.kind == "int":
            w = QSpinBox()
            w.setButtonSymbols(QSpinBox.ButtonSymbols.NoButtons)
            w.setRange(int(o.minimum or 0), int(o.maximum or 2**31 - 1))
            w.setValue(int(v))
            w.setKeyboardTracking(False)
            w.valueChanged.connect(lambda x, k=o.key: self._apply(k, x))
        elif o.kind == "float":
            w = QDoubleSpinBox()
            w.setButtonSymbols(QDoubleSpinBox.ButtonSymbols.NoButtons)
            w.setDecimals(3 if (o.maximum or 0) <= 10 else 1)
            w.setRange(float(o.minimum or 0), float(o.maximum or 1e9))
            w.setSingleStep(0.05 if (o.maximum or 0) <= 1 else 1.0)
            w.setValue(float(v))
            w.setKeyboardTracking(False)
            w.valueChanged.connect(lambda x, k=o.key: self._apply(k, x))
        elif o.kind == "choice":
            w = QComboBox()
            w.addItems(list(o.choices))
            w.setCurrentText(str(v))
            w.currentTextChanged.connect(lambda x, k=o.key: self._apply(k, x))
        elif o.kind == "pathlist":
            w = _PathList(
                v,
                lambda paths, k=o.key: self._apply(k, paths),
                "DBC (*.dbc)" if "dbc" in o.key else "Protocol (*.json)",
            )
        else:
            w = QLineEdit(", ".join(f"{x:X}" for x in v) if o.kind == "idlist" else str(v))
            w.editingFinished.connect(lambda k=o.key, w=w: self._apply(k, w.text()))
        return w

    def _reset(self, opts: list[Option]) -> None:
        for o in opts:
            self.settings.reset(o.key)
        self._external(None)

    def _external(self, key: str | None) -> None:
        """Reflect changes made elsewhere (CLI, agent, another dialog) without re-triggering them."""
        for k, (w, _err) in self.widgets.items():
            if key and k != key:
                continue
            v = self.settings.get(k)
            w.blockSignals(True)
            if isinstance(w, QCheckBox):
                w.setChecked(bool(v))
            elif isinstance(w, (QSpinBox, QDoubleSpinBox)):
                w.setValue(v)
            elif isinstance(w, QComboBox):
                w.setCurrentText(str(v))
            elif isinstance(w, _PathList):
                w.set_paths(v)
            elif isinstance(w, QLineEdit):
                w.setText(", ".join(f"{x:X}" for x in v) if isinstance(v, list) else str(v))
            w.blockSignals(False)

    def _search(self, text: str) -> None:
        text = text.lower().strip()
        for key, widgets in self.rows.items():
            o = next(o for o in SCHEMA if o.key == key)
            show = not text or text in o.label.lower() or text in o.help.lower() or text in key
            for w in widgets:
                w.setVisible(show)
        if text:
            for i, o in enumerate({o.group: o for o in SCHEMA}.values()):
                if any(text in x.label.lower() or text in x.help.lower() for x in SCHEMA if x.group == o.group):
                    self.nav.setCurrentRow(i)
                    break


class _PathList(QWidget):
    def __init__(self, paths: list[str], on_change: Callable[[list[str]], None], pattern: str) -> None:
        super().__init__()
        self.on_change, self.pattern = on_change, pattern
        self.list = QListWidget()
        self.list.setMaximumHeight(90)
        add = QPushButton("Add")
        rem = QPushButton("Remove")
        add.clicked.connect(self._add)
        rem.clicked.connect(self._remove)
        btns = QVBoxLayout()
        btns.addWidget(add)
        btns.addWidget(rem)
        btns.addStretch(1)
        lay = QHBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(self.list, 1)
        lay.addLayout(btns)
        self.set_paths(paths)

    def set_paths(self, paths: list[str]) -> None:
        self.list.clear()
        self.list.addItems(paths)

    def paths(self) -> list[str]:
        return [self.list.item(i).text() for i in range(self.list.count())]

    def _add(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Add file", "", self.pattern)
        if path:
            self.on_change([*self.paths(), path])
            self.set_paths([*self.paths(), path] if path not in self.paths() else self.paths())

    def _remove(self) -> None:
        row = self.list.currentRow()
        if row >= 0:
            paths = self.paths()
            del paths[row]
            self.on_change(paths)
            self.set_paths(paths)


# ---------------------------------------------------------------------------- protocol builder
TEMPLATE = {
    "name": "myproto",
    "title": "My protocol",
    "messages": [
        {
            "name": "Status",
            "id": "0x123",
            "mask": "0x7FF",
            "summary": "speed={speed} gear={gear}",
            "fields": [
                {"name": "speed", "start_byte": 0, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h"},
                {"name": "gear", "start_bit": 16, "length": 4, "values": {"0": "P", "1": "R", "2": "N", "3": "D"}},
            ],
        }
    ],
}


class ProtocolDialog(QDialog):
    """Write a protocol definition with live validation and a live preview against real frames from the capture."""

    applied = Signal(object, str)  # CustomProtocol, saved path

    def __init__(self, parent: QWidget | None, sample_frames: list[Frame], seed_id: int | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Protocol builder")
        self.resize(980, 620)
        self.samples = sample_frames
        spec = json.loads(json.dumps(TEMPLATE))
        if seed_id is not None:
            spec["messages"][0]["id"] = f"0x{seed_id:X}"
            spec["messages"][0]["mask"] = "0x1FFFFFFF" if seed_id > 0x7FF else "0x7FF"
        self.editor = QPlainTextEdit(json.dumps(spec, indent=2))
        self.editor.setFont(theme.mono_font(10))
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.preview = QTableWidget(0, 3)
        self.preview.setHorizontalHeaderLabels(["No.", "ID", "Decoded"])
        self.preview.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.preview.verticalHeader().hide()
        self.preview.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self._timer = QTimer(self, singleShot=True, interval=250)
        self._timer.timeout.connect(self._validate)
        self.editor.textChanged.connect(self._timer.start)
        openb = QPushButton("Open...")
        openb.clicked.connect(self._open)
        apply_b = QPushButton("Use for this session")
        apply_b.clicked.connect(lambda: self._apply(None))
        save = QPushButton("Save and enable...")
        save.setProperty("primary", True)
        save.clicked.connect(self._save)
        split = QSplitter()
        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.addWidget(self.editor, 1)
        ll.addWidget(self.status)
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(QLabel("Live preview on frames from this capture"))
        rl.addWidget(self.preview, 1)
        split.addWidget(left)
        split.addWidget(right)
        split.setSizes([520, 460])
        foot = QHBoxLayout()
        foot.addWidget(openb)
        foot.addStretch(1)
        foot.addWidget(apply_b)
        foot.addWidget(save)
        lay = QVBoxLayout(self)
        lay.addWidget(
            _title(
                "Define a protocol",
                "For buses Arbiter has no dissector for. Match frames by id and mask; fields are bit ranges with "
                "scale, offset, unit and value names. Fields become filterable as <name>.<field> and plottable.",
            )
        )
        lay.addWidget(split, 1)
        lay.addLayout(foot)
        self.proto: custom.CustomProtocol | None = None
        self._validate()

    def _validate(self) -> None:
        t = theme.current()
        try:
            self.proto = custom.from_dict(json.loads(self.editor.toPlainText()))
        except json.JSONDecodeError as exc:
            self.proto = None
            self.status.setText(
                f"<span style='color:{t.err}'>Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}</span>"
            )
            return
        except (ValueError, custom.ProtocolError) as exc:
            self.proto = None
            self.status.setText(f"<span style='color:{t.err}'>{exc}</span>")
            return
        fields = ", ".join(f"{self.proto.name}.{f.name}" for m in self.proto.messages for f in m.fields)
        self.status.setText(f"<span style='color:{t.ok}'>Valid.</span> Filter fields: {fields}")
        rows = []
        for k, f in enumerate(self.samples):
            out = self.proto.dissect(f)
            if out is not None:
                rows.append((k + 1, f.id_str(), out[1]))
            if len(rows) >= 200:
                break
        self.preview.setRowCount(len(rows))
        for r, (n, ident, text) in enumerate(rows):
            for c, v in enumerate((str(n), ident, text)):
                self.preview.setItem(r, c, QTableWidgetItem(v))

    def _open(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open protocol", "", "Protocol (*.json)")
        if path:
            try:
                with open(path, encoding="utf-8") as fh:
                    self.editor.setPlainText(fh.read())
            except OSError as exc:
                QMessageBox.warning(self, "Open", str(exc))

    def _apply(self, path: str | None) -> None:
        self._validate()
        if self.proto is None:
            return
        self.applied.emit(self.proto, path or "")
        self.accept()

    def _save(self) -> None:
        self._validate()
        if self.proto is None:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Save protocol", f"{self.proto.name}.json", "Protocol (*.json)")
        if path:
            custom.save(self.proto, path)
            self._apply(path)


# ---------------------------------------------------------------------------- replay
class ReplayDialog(QDialog):
    """Replay with an explicit arm step. Physical buses need a second confirmation; Esc or Stop halts immediately."""

    sent = Signal(object)

    def __init__(
        self,
        parent: QWidget | None,
        frames_all: list[Frame],
        frames_view: list[Frame],
        frames_sel: list[Frame],
        live_target: Any = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle("Replay")
        self.resize(560, 470)
        self.sets = {"all": frames_all, "view": frames_view, "sel": frames_sel}
        self.live_target = live_target
        self.r_all = QRadioButton(f"Every frame ({len(frames_all)})")
        self.r_view = QRadioButton(f"Frames shown by the display filter ({len(frames_view)})")
        self.r_sel = QRadioButton(f"Selected frames ({len(frames_sel)})")
        (self.r_sel if frames_sel else self.r_view).setChecked(True)
        self.r_sel.setEnabled(bool(frames_sel))
        self.target = QComboBox()
        self.target.setEditable(True)
        if live_target is not None:
            self.target.addItem(f"Current capture source ({live_target.describe()})", "live")
        for s in list_sources():
            self.target.addItem(f"{s['uri']}" + ("  (virtual)" if s["virtual"] else ""), s["uri"])
        self.speed = QDoubleSpinBox()
        self.speed.setRange(0, 100)
        self.speed.setValue(1.0)
        self.speed.setSuffix(" x   (0 = back to back)")
        self.loop = QCheckBox("Loop until stopped")
        self.rate = QSpinBox()
        self.rate.setRange(1, 20000)
        self.rate.setValue(2000)
        self.rate.setSuffix(" frames/s max")
        self.physical = QCheckBox(
            "I am connected to a real vehicle bus, the vehicle is stationary and replaying is safe"
        )
        self.physical.setVisible(False)
        self.arm = QPushButton("Arm replay")
        self.arm.setCheckable(True)
        self.arm.toggled.connect(self._armed)
        self.go = QPushButton("Start")
        self.go.setProperty("danger", True)
        self.go.setEnabled(False)
        self.go.clicked.connect(self._start)
        self.stop_b = QPushButton("Stop")
        self.stop_b.setEnabled(False)
        self.stop_b.clicked.connect(self._stop)
        self.bar = QProgressBar()
        self.msg = QLabel()
        self.msg.setWordWrap(True)
        form = QFormLayout()
        form.addRow("Target", self.target)
        form.addRow("Speed", self.speed)
        form.addRow("Rate cap", self.rate)
        form.addRow("", self.loop)
        btns = QHBoxLayout()
        btns.addWidget(self.arm)
        btns.addStretch(1)
        btns.addWidget(self.stop_b)
        btns.addWidget(self.go)
        lay = QVBoxLayout(self)
        lay.addWidget(
            _title(
                "Replay frames",
                "Puts recorded frames back on a bus with their original timing, like canplayer. "
                "Nothing is sent until you arm and start.",
            )
        )
        for r in (self.r_all, self.r_view, self.r_sel):
            lay.addWidget(r)
        lay.addLayout(form)
        lay.addWidget(self.physical)
        lay.addWidget(self.bar)
        lay.addWidget(self.msg)
        lay.addLayout(btns)
        self.rep = None
        self.src = None
        self.timer = QTimer(self, interval=100)
        self.timer.timeout.connect(self._poll)
        self.target.currentIndexChanged.connect(self._target_changed)
        self._target_changed()

    def _resolve(self):
        data = self.target.currentData()
        if data == "live":
            return self.live_target, False
        uri = data or self.target.currentText().split("  ")[0]
        return open_source(uri), True

    def _target_changed(self) -> None:
        try:
            src, _ = self._resolve()
            self.physical.setVisible(not src.virtual)
            self.msg.setText("" if src.can_send else f"{src.describe()} cannot transmit (listen-only)")
        except (SourceError, ValueError) as exc:
            self.msg.setText(str(exc))

    def _armed(self, on: bool) -> None:
        self.arm.setText("Armed" if on else "Arm replay")
        self.arm.setProperty("danger", on)
        self.arm.style().unpolish(self.arm)
        self.arm.style().polish(self.arm)
        self.go.setEnabled(on)

    def _frames(self) -> list[Frame]:
        return self.sets["sel" if self.r_sel.isChecked() else "view" if self.r_view.isChecked() else "all"]

    def _start(self) -> None:
        from ..core.replay import Replayer, ReplayError

        try:
            src, owned = self._resolve()
            if owned:
                src.open()
            rep = Replayer(
                self._frames(),
                src,
                self.speed.value(),
                self.loop.isChecked(),
                float(self.rate.value()),
                confirm_physical=self.physical.isChecked(),
            )
        except (SourceError, ReplayError, ValueError) as exc:
            self.msg.setText(str(exc))
            return
        self.src = src if owned else None
        self.rep = rep
        rep.arm().start()
        self.arm.setChecked(False)
        self.go.setEnabled(False)
        self.stop_b.setEnabled(True)
        self.bar.setMaximum(rep.status.total)
        self.timer.start()

    def _poll(self) -> None:
        if self.rep is None:
            return
        st = self.rep.status
        self.bar.setValue(st.position + 1 if st.sent else 0)
        self.msg.setText(
            f"{st.sent} sent"
            + (f", loop {st.loops + 1}" if self.loop.isChecked() else "")
            + (f". Error: {st.error}" if st.error else "")
        )
        if not st.running:
            self._finish()

    def _stop(self) -> None:
        if self.rep is not None:
            self.rep.stop()
        self._finish()

    def _finish(self) -> None:
        self.timer.stop()
        self.stop_b.setEnabled(False)
        if self.src is not None:
            self.src.close()
            self.src = None

    def keyPressEvent(self, e) -> None:
        if e.key() == Qt.Key.Key_Escape and self.rep is not None and self.rep.status.running:
            self._stop()
            return
        super().keyPressEvent(e)

    def closeEvent(self, e) -> None:
        self._stop()
        super().closeEvent(e)


# ---------------------------------------------------------------------------- results
class ResultsDialog(QDialog):
    """A sortable table of analysis results. Double-click calls `on_activate(row_dict)`."""

    def __init__(
        self,
        parent: QWidget | None,
        title: str,
        subtitle: str,
        rows: list[dict[str, Any]],
        columns: list[str] | None = None,
        on_activate: Callable[[dict], None] | None = None,
        extra: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(980, 560)
        self.rows = rows
        cols = columns or (list(rows[0].keys()) if rows else ["result"])
        table = QTableWidget(len(rows), len(cols))
        table.setHorizontalHeaderLabels(cols)
        table.verticalHeader().hide()
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        table.setAlternatingRowColors(True)
        for r, row in enumerate(rows):
            for c, k in enumerate(cols):
                v = row.get(k, "")
                if isinstance(v, (list, dict)):
                    v = json.dumps(v)
                item = QTableWidgetItem()
                item.setData(
                    Qt.ItemDataRole.DisplayRole,
                    v if isinstance(v, (int, float)) and not isinstance(v, bool) else str(v),
                )
                table.setItem(r, c, item)
        table.setSortingEnabled(True)
        table.horizontalHeader().setStretchLastSection(True)
        table.resizeColumnsToContents()
        if on_activate:
            table.itemDoubleClicked.connect(lambda it: on_activate(self._row(table, it.row(), cols)))
        copy = QPushButton("Copy as JSON")
        copy.clicked.connect(lambda: _clipboard(json.dumps(rows, indent=2, default=str)))
        close = QPushButton("Close")
        close.clicked.connect(self.accept)
        foot = QHBoxLayout()
        foot.addWidget(copy)
        foot.addStretch(1)
        foot.addWidget(close)
        lay = QVBoxLayout(self)
        lay.addWidget(_title(title, subtitle))
        if extra is not None:
            lay.addWidget(extra)
        lay.addWidget(table, 1)
        lay.addLayout(foot)

    @staticmethod
    def _row(table: QTableWidget, r: int, cols: list[str]) -> dict:
        return {c: table.item(r, k).text() if table.item(r, k) else "" for k, c in enumerate(cols)}


def _clipboard(text: str) -> None:
    from PySide6.QtWidgets import QApplication

    QApplication.clipboard().setText(text)


class TextDialog(QDialog):
    def __init__(self, parent: QWidget | None, title: str, text: str) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.resize(720, 520)
        ed = QPlainTextEdit(text)
        ed.setReadOnly(True)
        ed.setFont(theme.mono_font(10))
        b = QPushButton("Copy")
        b.clicked.connect(lambda: _clipboard(text))
        lay = QVBoxLayout(self)
        lay.addWidget(_title(title))
        lay.addWidget(ed, 1)
        lay.addWidget(b, 0, Qt.AlignmentFlag.AlignRight)


def mcp_command() -> list[str]:
    """How to start the MCP server from this installation (frozen bundle or Python environment)."""
    if getattr(sys, "frozen", False):
        exe = os.path.join(os.path.dirname(sys.executable), "arbiter" + (".exe" if sys.platform == "win32" else ""))
        return [exe, "mcp"]
    return [sys.executable, "-m", "arbiter.mcp.server"]


def mcp_config_text() -> str:
    cmd = mcp_command()
    server = {"command": cmd[0], "args": [*cmd[1:], "--allow", os.path.expanduser("~")]}
    return json.dumps({"mcpServers": {"arbiter": server}}, indent=2)


__all__ = [
    "CaptureDialog",
    "ProtocolDialog",
    "ReplayDialog",
    "ResultsDialog",
    "SettingsDialog",
    "TextDialog",
    "mcp_config_text",
    "threading",
]
