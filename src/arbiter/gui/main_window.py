"""The main window: Wireshark's three panes, Arbiter's analysis docks and the agent bridge."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from PySide6.QtCore import QFileSystemWatcher, QObject, QStringListModel, Qt, QTimer, Signal, Slot
from PySide6.QtGui import QAction, QKeySequence
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCompleter,
    QDockWidget,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QListWidget,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QSplitter,
    QTableView,
    QTableWidget,
    QToolButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .. import __version__
from ..core import formats, service
from ..core.analysis import expert as expmod
from ..core.analysis.busload import BusLoadMeter
from ..core.capture import CaptureFilter, CaptureStore, config_from_settings
from ..core.dissect import FIELDS
from ..core.dissect.fields import Item
from ..core.filter import FilterError, compile_filter
from ..core.session import CaptureSession
from ..core.settings import BY_KEY, Settings, coerce
from ..core.sources import SourceError
from ..core.sources.simulator import VehicleSimulator
from . import dialogs, icons, theme
from .models import C_DATA, C_ID, C_NO, C_PROTO, C_TIME, PacketModel, SortItem
from .state import UiState
from .widgets.busmap import BusMapPanel
from .widgets.cluster import SimulatorPanel
from .widgets.hexview import HexView
from .widgets.plot import PlotWidget

OPEN_FILTER = "Captures (*.pcapng *.pcap *.log *.candump *.txt *.asc *.csv *.blf *.trc);;All files (*)"
SAVE_FILTER = (
    "pcapng, opens in Wireshark (*.pcapng);;candump log (*.log);;Vector ASC (*.asc);;CSV (*.csv);;pcap (*.pcap)"
)


class _Invoker(QObject):
    """Runs callables on the GUI thread on behalf of the bridge thread and hands back the result."""

    call = Signal(object)

    def __init__(self) -> None:
        super().__init__()
        self.call.connect(self._run, Qt.ConnectionType.BlockingQueuedConnection)

    @Slot(object)
    def _run(self, box: list) -> None:
        fn = box[0]
        try:
            box.append(("ok", fn()))
        except Exception as exc:
            box.append(("err", exc))

    def __call__(self, fn):
        box = [fn]
        self.call.emit(box)
        kind, value = box[1]
        if kind == "err":
            raise value
        return value


class FilterBar(QWidget):
    apply = Signal(str)

    def __init__(self) -> None:
        super().__init__()
        self.edit = QLineEdit()
        self.edit.setPlaceholderText(
            "Display filter   e.g.  uds.nrc   obd.pid == 0x0c   can.id in {0x100..0x1ff}   can.data[0] & 0xf0 == 0x10"
        )
        self.edit.setClearButtonEnabled(True)
        self.edit.addAction(icons.icon("filter"), QLineEdit.ActionPosition.LeadingPosition)
        self.edit.setFont(theme.mono_font(10))
        self.words = QStringListModel()
        comp = QCompleter(self.words, self)
        comp.setCaseSensitivity(Qt.CaseSensitivity.CaseInsensitive)
        comp.setCompletionMode(QCompleter.CompletionMode.PopupCompletion)
        comp.setWidget(self.edit)
        comp.activated.connect(self._insert)
        self.comp = comp
        self.history: list[str] = []
        hist = QToolButton()
        hist.setText("Recent")
        hist.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.hist_menu = QMenu(hist)
        hist.setMenu(self.hist_menu)
        go = QPushButton("Apply")
        go.setProperty("primary", True)
        go.clicked.connect(self._submit)
        self.count = QLabel()
        self.count.setProperty("role", "pill")
        self.save_btn = QToolButton()
        self.save_btn.setText("Save filter")
        self.save_btn.setToolTip("Keep this filter as a one-click button (right-click a button to remove it)")
        self.save_btn.clicked.connect(self._save_current)
        self.buttons_row = QHBoxLayout()
        self.buttons_row.setContentsMargins(8, 0, 8, 4)
        self.buttons_row.setSpacing(4)
        self.saved: list[dict] = []
        self.on_saved_changed = None  # callback(list) set by the window
        top = QHBoxLayout()
        top.setContentsMargins(8, 6, 8, 4)
        top.addWidget(self.edit, 1)
        top.addWidget(hist)
        top.addWidget(self.save_btn)
        top.addWidget(go)
        top.addWidget(self.count)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addLayout(top)
        lay.addLayout(self.buttons_row)
        self.edit.returnPressed.connect(self._submit)
        self.edit.textEdited.connect(self._typed)
        self._typed("")

    def set_saved(self, saved: list[dict]) -> None:
        self.saved = [x for x in saved if isinstance(x, dict) and x.get("filter")]
        while self.buttons_row.count():
            item = self.buttons_row.takeAt(0)
            if item.widget():
                item.widget().deleteLater()
        for entry in self.saved:
            b = QToolButton()
            b.setText(entry.get("name") or entry["filter"])
            b.setToolTip(entry["filter"])
            b.setProperty("role", "pill")
            b.clicked.connect(lambda _c=False, f=entry["filter"]: (self.set_text(f), self._submit()))
            b.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            b.customContextMenuRequested.connect(lambda _p, e=entry: self._remove_saved(e))
            self.buttons_row.addWidget(b)
        self.buttons_row.addStretch(1)

    def _save_current(self) -> None:
        text = self.edit.text().strip()
        if not text or compile_error(text):
            return
        name, ok = QInputDialog.getText(self, "Save filter", "Button label:", text=text[:24])
        if ok:
            self.set_saved([*self.saved, {"name": name.strip() or text, "filter": text}])
            if self.on_saved_changed:
                self.on_saved_changed(self.saved)

    def _remove_saved(self, entry: dict) -> None:
        self.set_saved([e for e in self.saved if e is not entry])
        if self.on_saved_changed:
            self.on_saved_changed(self.saved)

    def set_history(self, history: list[str]) -> None:
        self.history = [h for h in history if isinstance(h, str)][:20]
        self.hist_menu.clear()
        for h in self.history:
            self.hist_menu.addAction(h, lambda h=h: (self.edit.setText(h), self._submit()))

    def refresh_words(self) -> None:
        self.words.setStringList(sorted(FIELDS))

    def _token(self) -> tuple[int, str]:
        text = self.edit.text()[: self.edit.cursorPosition()]
        start = max(text.rfind(c) for c in " (!&|{,") + 1
        return start, text[start:]

    def _typed(self, text: str) -> None:
        err = compile_error(text)
        self.edit.setProperty("state", "" if not text.strip() else ("bad" if err else "ok"))
        self.edit.setToolTip(err or "")
        self.edit.style().unpolish(self.edit)
        self.edit.style().polish(self.edit)
        _, tok = self._token()
        if len(tok) >= 2 and not tok[0].isdigit():
            self.comp.setCompletionPrefix(tok)
            if self.comp.completionCount():
                self.comp.complete()
        else:
            self.comp.popup().hide()

    def _insert(self, word: str) -> None:
        start, tok = self._token()
        text = self.edit.text()
        pos = self.edit.cursorPosition()
        self.edit.setText(text[:start] + word + text[pos:])
        self.edit.setCursorPosition(start + len(word))
        self._typed(self.edit.text())

    def _submit(self) -> None:
        text = self.edit.text().strip()
        if compile_error(text):
            return
        if text and text not in self.history:
            self.history.insert(0, text)
            del self.history[20:]
            self.hist_menu.clear()
            for h in self.history:
                self.hist_menu.addAction(h, lambda h=h: (self.edit.setText(h), self._submit()))
        self.apply.emit(text)

    def set_text(self, text: str) -> None:
        self.edit.setText(text)
        self._typed(text)


def compile_error(text: str) -> str | None:
    try:
        compile_filter(text)
        return None
    except FilterError as exc:
        return str(exc)


class MainWindow(QMainWindow):
    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self.settings = settings
        self.setWindowTitle("Arbiter")
        self.setWindowIcon(icons.app_icon())
        self.resize(1480, 900)
        self.setAcceptDrops(True)
        cfg, errors = config_from_settings(settings)
        self.store = CaptureStore(cfg, settings.get("capture.max_frames"), name="untitled")
        self.session: CaptureSession | None = None
        self.capture_path: str | None = None
        self.last_uri = "sim:?seed=1&level=1"
        self.meter = BusLoadMeter(settings.get("capture.bitrate"), settings.get("capture.data_bitrate"))
        self.expert = expmod.Expert(service.expert_config(settings))
        self._fed = 0  # absolute index up to which side panels have consumed frames
        self._filter_job: threading.Thread | None = None
        self._filter_cancel = threading.Event()
        self._filter_progress = 0.0
        self._pending_filter: str | None = None
        self._expert_rows = 0
        self._expert_counts: list[SortItem] = []
        self.traces: dict[str, dict[str, Any]] = {}
        self.ui = UiState()
        self.dirty = False  # live frames not yet saved
        self.saved_path: str | None = None
        self._loader: threading.Thread | None = None
        self._load_cancel = threading.Event()
        self._build()
        self._wire_settings()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(settings.get("display.refresh_ms"))
        self.invoker = _Invoker()
        self.bridge = None
        if settings.get("mcp.gui_bridge"):
            self._start_bridge()
        for e in errors:
            self.statusBar().showMessage(e, 8000)
        self._restore_ui_state()
        self._update_actions()

    # ------------------------------------------------------------------ layout
    def _build(self) -> None:
        s = self.settings
        mono = theme.mono_font(s.get("display.font_size"))
        self.model = PacketModel(self.store, self)
        self.model.set_mono(mono)
        self.model.time_format = s.get("display.time_format")
        self.model.colorize = s.get("display.colorize")
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(int(mono.pointSize() * 2.3))
        self.table.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.table.setShowGrid(False)
        self.table.setWordWrap(False)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        h = self.table.horizontalHeader()
        h.setStretchLastSection(True)
        h.setHighlightSections(False)
        self.table.setSortingEnabled(True)  # click a header to sort, click again to reverse
        self.table.sortByColumn(C_NO, Qt.SortOrder.AscendingOrder)
        for c, w in ((C_NO, 80), (C_TIME, 110), (2, 110), (C_ID, 90), (C_PROTO, 80), (5, 46), (C_DATA, 260)):
            self.table.setColumnWidth(c, w)
        self.table.selectionModel().currentRowChanged.connect(self._row_changed)
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._table_menu)
        self.empty = QLabel(self.table.viewport())
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty.setProperty("role", "muted")
        self.empty.setText(
            "<div style='font-size:15pt'>No frames yet</div><br>Open a capture with <b>Ctrl+O</b>, start a capture with <b>Ctrl+E</b>,<br>"
            "or capture from the <b>Virtual vehicle</b> to explore without hardware.<br><br>Drop a .pcapng, .log, .asc or .csv here."
        )

        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setUniformRowHeights(True)
        self.tree.itemSelectionChanged.connect(self._tree_selected)
        self.tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._tree_menu)
        self.hexview = HexView()
        self.hexview.set_font_size(s.get("display.font_size"))

        lower = QSplitter(Qt.Orientation.Horizontal)
        lower.addWidget(self.tree)
        lower.addWidget(self.hexview)
        lower.setSizes([620, 520])
        main = QSplitter(Qt.Orientation.Vertical)
        main.addWidget(self.table)
        main.addWidget(lower)
        main.setSizes([560, 300])
        self.filterbar = FilterBar()
        self.filterbar.refresh_words()
        self.filterbar.apply.connect(self.apply_filter)
        center = QWidget()
        cl = QVBoxLayout(center)
        cl.setContentsMargins(0, 0, 0, 0)
        cl.setSpacing(0)
        cl.addWidget(self.filterbar)
        cl.addWidget(main, 1)
        self.setCentralWidget(center)

        # docks
        self.busmap = BusMapPanel()
        self.busmap.model.fade = s.get("display.change_fade_ms") / 1000
        self.busmap.filter_id.connect(lambda i: self._filter_to(f"can.id == 0x{i}"))
        self.busmap.plot_byte.connect(lambda i, b, w: self.add_raw_trace(int(i, 16), b, w))
        self.busmap.infer_id.connect(lambda i: self.show_infer(int(i, 16)))
        self.plot = PlotWidget()
        plot_box = QWidget()
        pl = QVBoxLayout(plot_box)
        pl.setContentsMargins(6, 6, 6, 6)
        clear = QPushButton("Clear traces")
        clear.clicked.connect(self._clear_traces)
        pl.addWidget(self.plot, 1)
        pl.addWidget(clear, 0, Qt.AlignmentFlag.AlignRight)
        self.expert_table = QTableWidget(0, 5)
        self.expert_table.setHorizontalHeaderLabels(["Severity", "Group", "No.", "Count", "Summary"])
        self.expert_table.horizontalHeader().setStretchLastSection(True)
        self.expert_table.verticalHeader().hide()
        self.expert_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.expert_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.expert_table.setSortingEnabled(True)
        self.expert_table.sortByColumn(2, Qt.SortOrder.AscendingOrder)
        self.expert_table.itemDoubleClicked.connect(
            lambda it: self._goto_text(self.expert_table.item(it.row(), 2).text())
        )
        self.tx_table = QTableWidget(0, 6)
        self.tx_table.setHorizontalHeaderLabels(["Req", "Resp", "Ids", "Service", "ms", "Outcome"])
        self.tx_table.horizontalHeader().setStretchLastSection(True)
        self.tx_table.verticalHeader().hide()
        self.tx_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tx_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tx_table.setSortingEnabled(True)
        self.tx_table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
        self.tx_table.itemDoubleClicked.connect(lambda it: self._goto_text(self.tx_table.item(it.row(), 0).text()))
        tx_box = QWidget()
        tl = QVBoxLayout(tx_box)
        tl.setContentsMargins(6, 6, 6, 6)
        rb = QPushButton("Refresh")
        rb.clicked.connect(self.refresh_transactions)
        tl.addWidget(self.tx_table, 1)
        tl.addWidget(rb, 0, Qt.AlignmentFlag.AlignRight)
        self.notes_list = QListWidget()
        self.notes_list.itemDoubleClicked.connect(
            lambda it: self.select_frame(int(it.data(Qt.ItemDataRole.UserRole)) + 1)
        )
        self.agent_log = QListWidget()
        agent_box = QWidget()
        al = QVBoxLayout(agent_box)
        al.setContentsMargins(6, 6, 6, 6)
        self.agent_state = QLabel()
        self.agent_state.setWordWrap(True)
        self.agent_state.setProperty("role", "muted")
        cfgb = QPushButton("MCP config for your agent")
        cfgb.clicked.connect(
            lambda: dialogs.TextDialog(self, "Register Arbiter with an MCP client", self._mcp_help()).exec()
        )
        al.addWidget(self.agent_state)
        al.addWidget(self.agent_log, 1)
        al.addWidget(cfgb, 0, Qt.AlignmentFlag.AlignRight)
        self.sim_panel = SimulatorPanel()
        self.sim_panel.control.connect(self._sim_control)

        self.docks: dict[str, QDockWidget] = {}
        for key, title, widget, area in (
            ("busmap", "Bus map", self.busmap, Qt.DockWidgetArea.RightDockWidgetArea),
            ("simulator", "Virtual vehicle", self.sim_panel, Qt.DockWidgetArea.RightDockWidgetArea),
            ("plot", "Plot", plot_box, Qt.DockWidgetArea.BottomDockWidgetArea),
            ("expert", "Expert", self.expert_table, Qt.DockWidgetArea.BottomDockWidgetArea),
            ("transactions", "Diagnostics", tx_box, Qt.DockWidgetArea.BottomDockWidgetArea),
            ("notes", "Notes", self.notes_list, Qt.DockWidgetArea.BottomDockWidgetArea),
            ("agent", "Agent", agent_box, Qt.DockWidgetArea.BottomDockWidgetArea),
        ):
            d = QDockWidget(title, self)
            d.setObjectName(key)
            d.setWidget(widget)
            d.setFeatures(
                QDockWidget.DockWidgetFeature.DockWidgetMovable
                | QDockWidget.DockWidgetFeature.DockWidgetClosable
                | QDockWidget.DockWidgetFeature.DockWidgetFloatable
            )
            self.addDockWidget(area, d)
            self.docks[key] = d
        self.tabifyDockWidget(self.docks["busmap"], self.docks["simulator"])
        for k in ("expert", "transactions", "notes", "agent"):
            self.tabifyDockWidget(self.docks["plot"], self.docks[k])
        self.docks["busmap"].raise_()
        self.docks["plot"].raise_()
        self.resizeDocks([self.docks["busmap"]], [470], Qt.Orientation.Horizontal)
        self.resizeDocks([self.docks["plot"]], [230], Qt.Orientation.Vertical)

        self._build_actions()
        sb = self.statusBar()
        self.st_source = QLabel("Idle")
        self.st_rate = QLabel()
        self.st_load = QLabel()
        self.st_frames = QLabel()
        self.st_replay = QLabel()
        for w in (self.st_source, self.st_rate, self.st_load):
            sb.addWidget(w)
        sb.addPermanentWidget(self.st_replay)
        sb.addPermanentWidget(self.st_frames)

    def _act(
        self,
        text: str,
        slot,
        shortcut: str | QKeySequence.StandardKey | None = None,
        icon: str | None = None,
        tip: str = "",
    ) -> QAction:
        a = QAction(text, self)
        if icon:
            a.setIcon(icons.icon(icon))
        if shortcut:
            a.setShortcut(QKeySequence(shortcut) if isinstance(shortcut, str) else shortcut)
        a.setToolTip(tip or text + (f"  ({a.shortcut().toString()})" if shortcut else ""))
        a.triggered.connect(slot)
        return a

    def _build_actions(self) -> None:
        self.a_open = self._act("Open...", self.open_dialog, QKeySequence.StandardKey.Open, "open")
        self.a_save = self._act("Save", self.save, QKeySequence.StandardKey.Save, "save", "Save (Ctrl+S)")
        self.a_save_as = self._act("Save as...", self.save_dialog, QKeySequence.StandardKey.SaveAs)
        self.a_export = self._act("Export displayed frames...", lambda: self.save_dialog(displayed=True))
        self.a_start = self._act("Start capture...", self.start_dialog, "Ctrl+E", "start", "Start capture (Ctrl+E)")
        self.a_stop = self._act("Stop capture", self.stop_capture, "Ctrl+.", "stop")
        self.a_restart = self._act("Restart capture", self.restart_capture, "Ctrl+Shift+R", "restart")
        self.a_replay = self._act(
            "Replay...", self.replay_dialog, "Ctrl+R", "replay", "Replay frames onto a bus (Ctrl+R)"
        )
        self.a_scroll = self._act("Follow live capture", self._toggle_scroll, None, "scroll")
        self.a_scroll.setCheckable(True)
        self.a_scroll.setChecked(self.settings.get("display.autoscroll"))
        self.a_settings = self._act("Settings...", self.settings_dialog, "Ctrl+,", "settings")
        tb = self.addToolBar("Main")
        tb.setObjectName("main-toolbar")
        tb.setMovable(False)
        tb.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        for a in (
            self.a_open,
            self.a_save,
            None,
            self.a_start,
            self.a_stop,
            self.a_restart,
            None,
            self.a_replay,
            self.a_scroll,
            None,
        ):
            if a is None:
                tb.addSeparator()
            else:
                tb.addAction(a)
        for key, ic, tip in (
            ("busmap", "map", "Bus map"),
            ("plot", "plot", "Plot"),
            ("agent", "agent", "Agent activity"),
        ):
            tb.addAction(self._act(tip, lambda _c=False, k=key: self.show_panel(k), None, ic, tip))
        spacer = QWidget()
        spacer.setSizePolicy(spacer.sizePolicy().horizontalPolicy().Expanding, spacer.sizePolicy().verticalPolicy())
        tb.addWidget(spacer)
        tb.addAction(self.a_settings)

        mb = self.menuBar()
        f = mb.addMenu("&File")
        f.addAction(self.a_open)
        self.recent_menu = f.addMenu("Open recent")
        self.recent_menu.aboutToShow.connect(self._fill_recent)
        f.addActions([self.a_save, self.a_save_as, self.a_export])
        f.addSeparator()
        f.addAction(self._act("Load DBC...", self.load_dbc_dialog, "Ctrl+D"))
        f.addSeparator()
        f.addAction(self._act("Quit", self.close, QKeySequence.StandardKey.Quit))
        e = mb.addMenu("&Edit")
        e.addAction(self._act("Focus display filter", lambda: self.filterbar.edit.setFocus(), "Ctrl+F"))
        e.addAction(self._act("Go to frame...", self.goto_dialog, "Ctrl+G"))
        e.addAction(self._act("Next frame with this id", lambda: self._jump_same_id(1), "Ctrl+Down"))
        e.addAction(self._act("Previous frame with this id", lambda: self._jump_same_id(-1), "Ctrl+Up"))
        e.addAction(self._act("Next note", lambda: self._jump_note(1), "F3"))
        e.addAction(self._act("Previous note", lambda: self._jump_note(-1), "Shift+F3"))
        e.addAction(self._act("First frame", lambda: self._jump_edge(0), "Ctrl+Home"))
        e.addAction(self._act("Last frame", lambda: self._jump_edge(-1), "Ctrl+End"))
        e.addSeparator()
        e.addAction(self._act("Copy selected frames as text", lambda: self._copy("text"), "Ctrl+Shift+C"))
        e.addAction(self._act("Copy selected frames as candump log", lambda: self._copy("log")))
        e.addAction(self._act("Copy protocol tree", lambda: self._copy("tree"), "Ctrl+Alt+C"))
        e.addAction(self._act("Add note to selected frame...", self.note_dialog, "Ctrl+M"))
        e.addSeparator()
        e.addAction(self.a_settings)
        v = mb.addMenu("&View")
        for key, d in self.docks.items():
            act = d.toggleViewAction()
            act.setText(d.windowTitle())
            v.addAction(act)
            assert key
        v.addSeparator()
        v.addAction(self._act("Toggle light/dark theme", self._toggle_theme, "Ctrl+Shift+T"))
        v.addAction(self._act("Larger text", lambda: self._font_step(1), QKeySequence.StandardKey.ZoomIn))
        v.addAction(self._act("Smaller text", lambda: self._font_step(-1), QKeySequence.StandardKey.ZoomOut))
        c = mb.addMenu("&Capture")
        c.addActions([self.a_start, self.a_stop, self.a_restart])
        c.addSeparator()
        c.addAction(self._act("Clear frames", self.clear_frames, "Ctrl+Shift+X"))
        a = mb.addMenu("&Analyze")
        a.addAction(self._act("Infer fields...", lambda: self.show_infer(None), "Ctrl+I"))
        a.addAction(self._act("Diff baseline vs action...", self.diff_dialog))
        a.addAction(self._act("Correlate with OBD PID / signal...", self.correlate_dialog))
        a.addAction(self._act("Fingerprint vehicle", self.fingerprint_dialog))
        a.addSeparator()
        a.addAction(self._act("Discover ECUs and UDS services (active)...", self.scan_dialog))
        a.addAction(self._act("Expert information (full rescan)", self.rescan_expert))
        a.addSeparator()
        a.addAction(self._act("Define protocol...", lambda: self.protocol_dialog(None), "Ctrl+P"))
        a.addAction(self._act("Export inferred DBC...", self.export_inferred_dbc))
        st = mb.addMenu("&Statistics")
        st.addAction(self._act("Identifiers and bus load", self.stats_dialog, "Ctrl+Shift+S"))
        st.addAction(
            self._act("Diagnostic transactions", lambda: (self.refresh_transactions(), self.show_panel("transactions")))
        )
        st.addAction(self._act("Bus load graph", self.busload_graph))
        r = mb.addMenu("&Replay")
        r.addAction(self.a_replay)
        r.addAction(self._act("Replay bisect (find the frame behind an action)...", self.bisect_dialog))
        h = mb.addMenu("&Help")
        h.addAction(self._act("Display filter reference", self.filter_help, "F1"))
        h.addAction(
            self._act(
                "MCP setup for agents",
                lambda: dialogs.TextDialog(self, "Register Arbiter with an MCP client", self._mcp_help()).exec(),
            )
        )
        h.addAction(self._act("About Arbiter", self.about))

    # ------------------------------------------------------------------ settings, live
    def _wire_settings(self) -> None:
        self.settings.subscribe(lambda k, v: QTimer.singleShot(0, lambda: self._setting_changed(k, v)))
        self.watcher = QFileSystemWatcher(self)
        if self.settings.path:
            # Watch the directory as well, so a settings file created later (first run) is still picked up live.
            try:
                self.settings.path.parent.mkdir(parents=True, exist_ok=True)
                self.watcher.addPath(str(self.settings.path.parent))
            except OSError:
                pass
            if self.settings.path.exists():
                self.watcher.addPath(str(self.settings.path))
        self.watcher.fileChanged.connect(self._settings_file_changed)
        self.watcher.directoryChanged.connect(self._settings_dir_changed)

    def _settings_dir_changed(self, _path: str) -> None:
        p = self.settings.path
        if p and p.exists() and str(p) not in self.watcher.files():
            self.watcher.addPath(str(p))
            self._settings_file_changed(str(p))

    def _settings_file_changed(self, path: str) -> None:
        """Another process (CLI, agent) changed the settings file: apply what differs, live."""
        # Only apply keys present in a file that parsed. A transient read failure (Windows reports the change while the
        # writer is still replacing the file) must never reset live values to their defaults.
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            QTimer.singleShot(150, lambda: Path(path).exists() and self._settings_file_changed(path))
            return
        if not isinstance(raw, dict):
            return
        for k, v in raw.items():
            if k not in BY_KEY:
                continue
            try:
                clean = coerce(BY_KEY[k], v)
            except (ValueError, TypeError):
                continue
            if self.settings.get(k) != clean:
                self.settings.set(k, clean, persist=False)
        if path not in self.watcher.files() and Path(path).exists():
            self.watcher.addPath(path)

    def _setting_changed(self, key: str, value: Any) -> None:
        app = QApplication.instance()
        if key in ("display.theme", "display.font_size"):
            theme.apply(app, self.settings.get("display.theme"), self.settings.get("display.font_size"))
            mono = theme.mono_font(self.settings.get("display.font_size"))
            self.model.set_mono(mono)
            self.table.verticalHeader().setDefaultSectionSize(int(mono.pointSize() * 2.3))
            self.hexview.set_font_size(self.settings.get("display.font_size"))
            self.filterbar.edit.setFont(theme.mono_font(self.settings.get("display.font_size")))
            self.table.viewport().update()
        elif key == "display.time_format":
            self.model.time_format = value
            self.model.resort()
            self.table.viewport().update()
        elif key == "display.colorize":
            self.model.colorize = value
            self.table.viewport().update()
        elif key == "display.autoscroll":
            self.a_scroll.setChecked(value)
        elif key == "display.refresh_ms":
            self.timer.setInterval(value)
        elif key == "display.change_fade_ms":
            self.busmap.model.fade = value / 1000
        elif key in ("capture.bitrate", "capture.data_bitrate"):
            self.meter.bitrate = self.settings.get("capture.bitrate")
            self.meter.data_bitrate = self.settings.get("capture.data_bitrate")
            self.expert.config.bitrate = self.meter.bitrate
        elif key == "capture.max_frames":
            self.store.max_frames = value
        elif key.startswith("analysis."):
            cfg = service.expert_config(self.settings)
            self.expert.config.learn_seconds, self.expert.config.injection_ratio, self.expert.config.busload_warn = (
                cfg.learn_seconds,
                cfg.injection_ratio,
                cfg.busload_warn,
            )
        elif key.startswith("dissect."):
            self.redissect()
        elif key == "mcp.gui_bridge":
            if value and self.bridge is None:
                self._start_bridge()
            elif not value and self.bridge is not None:
                self.bridge.stop()
                self.bridge = None
                self._agent_state()
        self.statusBar().showMessage(f"{key} = {json.dumps(value)}", 3000)

    def redissect(self) -> None:
        cfg, errors = config_from_settings(self.settings)
        t0 = time.perf_counter()
        self.store.reconfigure(cfg)
        self.filterbar.refresh_words()
        self.model.refresh()
        self._row_changed(self.table.currentIndex(), None)
        msg = f"Re-dissected {self.store.count} frames in {time.perf_counter() - t0:.2f} s"
        self.statusBar().showMessage("; ".join([msg, *errors]), 6000)

    # ------------------------------------------------------------------ the tick
    def _tick(self) -> None:
        added = self.model.refresh()
        self.empty.setVisible(self.model.rowCount() == 0)
        self.empty.resize(self.table.viewport().size())
        if added and self.a_scroll.isChecked() and self.session is not None:
            if self.model.newest_at_top:
                self.table.scrollToTop()
            else:
                self.table.scrollToBottom()
        self._feed_panels()
        self._status()
        if self.session is not None and self.session.error:
            err = self.session.error
            self.session.error = ""
            QMessageBox.warning(self, "Capture stopped", err)
            self._update_actions()
        if self._loader is not None and not self._loader.is_alive():
            self._finish_load()
        if self._filter_job is not None and not self._filter_job.is_alive():
            self._filter_job = None
            self.model.refresh()
            if self._pending_filter is not None:
                text, self._pending_filter = self._pending_filter, None
                self.apply_filter(text)

    def _feed_panels(self) -> None:
        with self.store.lock:
            base, end = self.store.base, len(self.store)
            start = max(self._fed, base)
            if (
                end - start > 50000
            ):  # catching up after a big file load: skip straight to the recent past for live panels
                start = end - 50000
            # a fixed budget per tick keeps the window responsive while side panels catch up after a large load
            stop = min(end, start + 6000)
            new = [(i, self.store.frames[i - base], self.store.protocols[i - base]) for i in range(start, stop)]
        self._fed = stop
        if not new:
            if self.busmap.isVisible():
                self.busmap.tick()
            return
        frames = [f for _, f, _ in new]
        self.busmap.model.feed(frames)
        if self.busmap.isVisible():
            self.busmap.tick()
        for f in frames:
            self.meter.add(f)
        for i, f, proto in new:
            fields = self.store.dissect(i).fields() if proto in expmod.DIAG_PROTOCOLS else None
            self.expert.feed(i, f, proto, fields)
        self._expert_refresh()
        self._feed_traces(new)
        sim = self._simulator()
        if sim is not None and self.docks["simulator"].isVisible():
            self.sim_panel.update_state(sim.state)

    def _status(self) -> None:
        t = theme.current()
        if self.session is not None and self.session.running:
            self.st_source.setText(f"<span style='color:{t.ok}'>●</span> {self.session.source.describe()}")
            self.st_rate.setText(f"{self.session.rate():,.0f} frames/s")
            load = self.meter.load()
            color = t.err if load > self.settings.get("analysis.busload_warn") else t.muted
            self.st_load.setText(
                f"<span style='color:{color}'>bus load {load:.1f}%</span> at {self.meter.bitrate // 1000} kbit/s"
            )
        else:
            self.st_source.setText(f"<span style='color:{t.muted}'>●</span> " + (self.capture_path or "Idle"))
            self.st_rate.setText("")
            self.st_load.setText("")
        shown = self.model.rowCount()
        total = self.store.count
        dropped = f", {self.store.base:,} oldest dropped" if self.store.base else ""
        filt = f"  filtering {self._filter_progress * 100:.0f}%" if self._filter_job else ""
        if self._loader is not None:
            filt += "  loading... (Esc to cancel)"
        self.st_frames.setText(f"{shown:,} shown / {total:,} frames{dropped}{filt}")
        self.filterbar.count.setText(f"{shown:,} / {total:,}")

    def _update_actions(self) -> None:
        live = self.session is not None and self.session.running
        self.a_stop.setEnabled(live)
        self.a_restart.setEnabled(self.session is not None)
        self.sim_panel.setEnabled(self._simulator() is not None)
        if self._simulator() is not None:
            self.sim_panel.status.setText(
                "Driving the virtual vehicle. Replay recorded frames onto it with Ctrl+R and watch the cluster react."
            )

    # ------------------------------------------------------------------ files
    def open_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Open capture", "", OPEN_FILTER)
        if path:
            self.open_file(path)

    def open_file(self, path: str, wait: bool = False) -> None:
        """Open a capture. Frames stream into the window from a background thread, so large files never freeze the UI."""
        if not self._confirm_discard():
            return
        self.stop_capture()
        self._cancel_load()
        if not Path(path).is_file():
            QMessageBox.warning(self, "Open capture", f"{path} does not exist")
            return
        cfg, errors = config_from_settings(self.settings)
        # Files keep every frame: the live-capture limit only applies to live captures.
        store = CaptureStore(cfg, max_frames=50_000_000, name=Path(path).name)
        self._use_store(store)
        self.capture_path = path
        self.saved_path = None
        self.dirty = False
        self.setWindowTitle(f"Arbiter  ·  {Path(path).name}")
        self.ui.add_recent(path)
        cancel = threading.Event()
        self._load_cancel = cancel
        result: dict[str, Any] = {"t0": time.perf_counter(), "errors": errors}

        def work() -> None:
            batch: list = []
            try:
                for f in formats.load(path):
                    if cancel.is_set():
                        break
                    batch.append(f)
                    if len(batch) >= 20000:
                        store.extend(batch)
                        batch = []
                store.extend(batch)
            except (OSError, ValueError) as exc:
                result["error"] = str(exc)

        self._loader = threading.Thread(target=work, name="load", daemon=True)
        self._load_info = (path, result, cancel)
        self._loader.start()
        if wait:
            self._loader.join()
            self._finish_load()

    def _cancel_load(self) -> None:
        if self._loader is not None and self._loader.is_alive():
            self._load_cancel.set()
            self._loader.join(5)
        self._loader = None

    def _finish_load(self) -> None:
        path, result, cancel = self._load_info
        self._loader = None
        self.model.refresh()  # show the last batch now rather than on the next tick
        if "error" in result and self.store.count == 0:
            QMessageBox.warning(self, "Open capture", f"Cannot read {path}:\n{result['error']}")
            return
        took = time.perf_counter() - result["t0"]
        msg = f"Loaded {self.store.count:,} frames in {took:.2f} s" + (" (cancelled)" if cancel.is_set() else "")
        if "error" in result:
            msg += f"; stopped early: {result['error']}"
        self.statusBar().showMessage("; ".join([msg, *result["errors"]]), 8000)
        if self.filterbar.edit.text().strip():
            self.apply_filter(self.filterbar.edit.text().strip())
        self.refresh_transactions()

    def _use_store(self, store: CaptureStore) -> None:
        self.store = store
        self.model.set_store(store)
        self.busmap.model.reset()
        self.meter = BusLoadMeter(self.settings.get("capture.bitrate"), self.settings.get("capture.data_bitrate"))
        self.expert = expmod.Expert(service.expert_config(self.settings))
        self._expert_rows = 0
        self._expert_counts = []
        self.expert_table.setRowCount(0)
        self._fed = 0
        self.notes_list.clear()
        for tr in self.traces.values():
            tr["trace"].xs.clear()
            tr["trace"].ys.clear()
        self.tree.clear()
        self.hexview.set_frame(b"", None)

    def save(self) -> None:
        """Save to the file last saved with Save as; otherwise ask where (original captures are never overwritten silently)."""
        if self.saved_path:
            self._write(self.saved_path, False)
        else:
            self.save_dialog()

    def save_dialog(self, displayed: bool = False) -> None:
        name = Path(self.capture_path).stem if self.capture_path else "capture"
        path, chosen = QFileDialog.getSaveFileName(self, "Save frames", f"{name}.pcapng", SAVE_FILTER)
        if not path:
            return
        if not Path(path).suffix:
            path += "." + chosen.split("*.")[-1].rstrip(")")
        self._write(path, displayed)

    def _write(self, path: str, displayed: bool) -> bool:
        with self.store.lock:
            for i, note in self.model.notes.items():
                if i >= self.store.base:
                    self.store.frames[i - self.store.base].set_note(note)
        try:
            n = self.store.save(path, self.store.indices() if displayed else None)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Save", str(exc))
            return False
        if not displayed:
            self.saved_path = path
            self.dirty = False
            self.ui.add_recent(path)
        self.statusBar().showMessage(f"Saved {n:,} frames to {path}", 6000)
        return True

    def _confirm_discard(self) -> bool:
        """Ask before throwing away a live capture that has not been saved. Returns False to abort."""
        live_frames = self.dirty and self.store.count > 0
        if not live_frames or not self.settings.get("display.confirm_discard"):
            return True
        box = QMessageBox(self)
        box.setWindowTitle("Unsaved capture")
        box.setText(f"The live capture holds {self.store.count:,} frames that have not been saved.")
        box.setStandardButtons(
            QMessageBox.StandardButton.Save | QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel
        )
        box.setDefaultButton(QMessageBox.StandardButton.Save)
        ans = box.exec()
        if ans == QMessageBox.StandardButton.Save:
            self.save_dialog()
            return not self.dirty
        return ans == QMessageBox.StandardButton.Discard

    def load_dbc_dialog(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Load DBC", "", "DBC (*.dbc)")
        if path:
            files = self.settings.get("dissect.dbc_files")
            if path not in files:
                self.settings.set("dissect.dbc_files", [*files, path])

    def dragEnterEvent(self, e) -> None:
        if e.mimeData().hasUrls():
            e.acceptProposedAction()

    def dropEvent(self, e) -> None:
        for url in e.mimeData().urls():
            p = url.toLocalFile()
            if p.lower().endswith(".dbc"):
                self.settings.set("dissect.dbc_files", [*self.settings.get("dissect.dbc_files"), p])
            elif p.lower().endswith(".json"):
                self.settings.set("dissect.protocol_files", [*self.settings.get("dissect.protocol_files"), p])
            else:
                self.open_file(p)
            break

    # ------------------------------------------------------------------ capture
    def start_dialog(self) -> None:
        d = dialogs.CaptureDialog(self, self.settings)
        if d.exec():
            self.start_capture(d.uri.text().strip(), d.cfilter.text().strip())

    def start_capture(self, uri: str, capture_filter: str = "") -> None:
        if not self._confirm_discard():
            return
        self._cancel_load()
        self.stop_capture()
        cfg, errors = config_from_settings(self.settings)
        store = CaptureStore(cfg, self.settings.get("capture.max_frames"), name=uri)
        try:
            store.capture_filter = CaptureFilter(capture_filter)
            sess = CaptureSession(uri, store)
            sess.start()
        except (SourceError, ValueError) as exc:
            QMessageBox.warning(self, "Start capture", str(exc))
            return
        if self.filterbar.edit.text().strip():
            store.set_filter(self.filterbar.edit.text().strip())
        self._use_store(store)
        self.session = sess
        self.last_uri = uri
        self.capture_path = None
        self.saved_path = None
        self.dirty = True
        self.setWindowTitle(f"Arbiter  ·  capturing {sess.source.describe()}")
        sim = self._simulator()
        if sim is not None:
            sim.listeners.append(lambda st: None)
            self.show_panel("simulator")
        self._update_actions()
        for e in errors:
            self.statusBar().showMessage(e, 6000)

    def stop_capture(self) -> None:
        if self.session is not None and self.session.running:
            self.session.stop()
            self.setWindowTitle("Arbiter  ·  stopped capture")
            QTimer.singleShot(200, self.refresh_transactions)
        self._update_actions()

    def restart_capture(self) -> None:
        self.start_capture(self.last_uri, self.store.capture_filter.text)

    def clear_frames(self) -> None:
        self.store.clear()
        self._use_store(self.store)
        self.model.refresh()

    def _simulator(self) -> VehicleSimulator | None:
        if self.session is not None and self.session.running and isinstance(self.session.source, VehicleSimulator):
            return self.session.source
        return None

    def _sim_control(self, name: str, value: Any) -> None:
        sim = self._simulator()
        if sim is not None:
            sim.control(name, value)

    # ------------------------------------------------------------------ filtering
    def apply_filter(self, text: str) -> None:
        if self._filter_job is not None:
            self._filter_cancel.set()
            self._pending_filter = text
            return
        self._filter_cancel = threading.Event()
        cancel = self._filter_cancel
        store = self.store

        def work() -> None:
            try:
                store.set_filter(text, progress=lambda p: setattr(self, "_filter_progress", p), cancel=cancel)
            except FilterError:
                pass

        self._filter_progress = 0.0
        self.filterbar.set_text(text)
        if store.count < 20000:
            work()
            self.model.refresh()
            return
        self._filter_job = threading.Thread(target=work, daemon=True)
        self._filter_job.start()

    def _filter_to(self, text: str) -> None:
        self.filterbar.set_text(text)
        self.apply_filter(text)

    # ------------------------------------------------------------------ selection
    def _row_changed(self, cur, _prev) -> None:
        if not cur.isValid():
            return
        try:
            idx = self.model.abs_index(cur.row())
            d = self.store.dissect(idx)
            f = self.store.frame(idx)
        except IndexError:
            return
        self.tree.clear()

        def add(parent, item: Item) -> None:
            node = QTreeWidgetItem([item.label])
            node.setData(0, Qt.ItemDataRole.UserRole, (item.abbrev, item.value, item.offset, item.length, item.source))
            node.setToolTip(0, item.abbrev)
            if item.severity:
                c = {"error": theme.current().err, "warn": theme.current().warn, "note": theme.current().obd}.get(
                    item.severity
                )
                if c:
                    from PySide6.QtGui import QBrush, QColor

                    node.setForeground(0, QBrush(QColor(c)))
            (parent.addChild if isinstance(parent, QTreeWidgetItem) else parent.addTopLevelItem)(node)
            for ch in item.children:
                add(node, ch)
            if item.children and item.abbrev not in ("can",) and item.abbrev.count(".") == 0:
                node.setExpanded(True)

        for root in d.tree:
            add(self.tree, root)
        for k in range(self.tree.topLevelItemCount()):
            self.tree.topLevelItem(k).setExpanded(
                k == self.tree.topLevelItemCount() - 1 or self.tree.topLevelItemCount() == 1
            )
        self.hexview.set_frame(f.data, d.reassembled)

    def _tree_selected(self) -> None:
        items = self.tree.selectedItems()
        if not items:
            return
        _abbrev, _value, offset, length, source = items[0].data(0, Qt.ItemDataRole.UserRole)
        self.hexview.highlight(source, offset, length)

    def select_frame(self, number: int) -> bool:
        idx = number - 1
        row = self.model.row_of(idx)
        if row is None:
            if self.store.view is not None and self.store.base <= idx < len(self.store):
                self._filter_to("")
                self.model.refresh()
                row = self.model.row_of(idx)
            if row is None:
                return False
        ix = self.model.index(row, 0)
        self.table.setCurrentIndex(ix)
        self.table.scrollTo(ix, QAbstractItemView.ScrollHint.PositionAtCenter)
        self.a_scroll.setChecked(False)
        return True

    def _goto_text(self, text: str) -> None:
        try:
            self.select_frame(int(text))
        except ValueError:
            pass

    def goto_dialog(self) -> None:
        n, ok = QInputDialog.getInt(self, "Go to frame", "Frame number", 1, 1, max(1, len(self.store)))
        if ok and not self.select_frame(n):
            self.statusBar().showMessage(f"Frame {n} is not available", 4000)

    def _selected_indices(self) -> list[int]:
        rows = sorted({ix.row() for ix in self.table.selectionModel().selectedRows()})
        return [self.model.abs_index(r) for r in rows]

    def _table_menu(self, pos) -> None:
        ix = self.table.indexAt(pos)
        if not ix.isValid():
            return
        idx = self.model.abs_index(ix.row())
        f = self.store.frame(idx)
        m = QMenu(self)
        m.addAction(f"Filter: can.id == 0x{f.id_str()}", lambda: self._filter_to(f"can.id == 0x{f.id_str()}"))
        m.addAction(f"Exclude 0x{f.id_str()}", lambda: self._filter_to(self._and(f"can.id != 0x{f.id_str()}")))
        m.addSeparator()
        m.addAction("Add note...", self.note_dialog)
        m.addAction(f"Infer fields of 0x{f.id_str()}", lambda: self.show_infer(f.arbitration_id))
        m.addAction(f"Define protocol for 0x{f.id_str()}...", lambda: self.protocol_dialog(f.arbitration_id))
        da = m.addMenu("Decode As")
        for proto in ("isotp", "canopen", "j1939", "raw"):
            da.addAction(proto, lambda p=proto: self._decode_as(f.arbitration_id, p))
        m.addSeparator()
        m.addAction("Replay selected frames...", self.replay_dialog)
        m.addAction("Copy as text", lambda: self._copy("text"))
        m.addAction("Copy as candump log", lambda: self._copy("log"))
        m.addAction(
            "Copy as cansend",
            lambda: QApplication.clipboard().setText(
                "\n".join(self.store.frame(i).candump() for i in self._selected_indices())
            ),
        )
        m.exec(self.table.viewport().mapToGlobal(pos))

    def _and(self, term: str) -> str:
        cur = self.filterbar.edit.text().strip()
        return f"({cur}) && {term}" if cur else term

    def _decode_as(self, can_id: int, proto: str) -> None:
        from ..core.settings import parse_decode_as

        table = parse_decode_as(self.settings.get("dissect.decode_as"))
        table[can_id] = proto
        self.settings.set("dissect.decode_as", ", ".join(f"{k:X}={v}" for k, v in table.items()))

    def _tree_menu(self, pos) -> None:
        it = self.tree.itemAt(pos)
        if it is None:
            return
        abbrev, value, *_ = it.data(0, Qt.ItemDataRole.UserRole)
        if not abbrev:
            return
        m = QMenu(self)
        expr = filter_expr(abbrev, value)
        m.addAction(f"Apply as filter:  {expr}", lambda: self._filter_to(expr))
        m.addAction(f"And:  {expr}", lambda: self._filter_to(self._and(expr)))
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            m.addAction(f"Plot {abbrev}", lambda: self.add_field_trace(abbrev))
        m.addAction(
            "Copy value",
            lambda: QApplication.clipboard().setText(value.hex() if isinstance(value, bytes) else str(value)),
        )
        m.exec(self.tree.viewport().mapToGlobal(pos))

    # ------------------------------------------------------------------ notes
    def note_dialog(self) -> None:
        sel = self._selected_indices()
        if not sel:
            return
        text, ok = QInputDialog.getText(
            self, "Note", f"Note for frame {sel[0] + 1}:", text=self.model.notes.get(sel[0], "")
        )
        if ok:
            self.add_note(sel[0], text, "you")

    def add_note(self, idx: int, note: str, who: str) -> None:
        if note:
            self.model.notes[idx] = note
        else:
            self.model.notes.pop(idx, None)
        self.notes_list.clear()
        for i, n in sorted(self.model.notes.items()):
            from PySide6.QtWidgets import QListWidgetItem

            it = QListWidgetItem(f"#{i + 1}   {n}")
            it.setData(Qt.ItemDataRole.UserRole, i)
            self.notes_list.addItem(it)
        self.table.viewport().update()
        self.statusBar().showMessage(f"Note on frame {idx + 1} by {who}", 4000)

    # ------------------------------------------------------------------ plots
    def add_raw_trace(self, can_id: int, byte: int, width: int = 1) -> None:
        n = abs(width)
        name = f"0x{can_id:X}[{byte}]" if n == 1 else f"0x{can_id:X}[{byte}:{byte + n}] {'BE' if width > 0 else 'LE'}"
        tr = self.plot.add_trace(name)
        self.traces[name] = {
            "kind": "raw",
            "id": can_id,
            "byte": byte,
            "width": n,
            "order": "big" if width > 0 else "little",
            "trace": tr,
        }
        self._backfill(name)
        self.show_panel("plot")

    def add_field_trace(self, field: str) -> None:
        tr = self.plot.add_trace(field)
        self.traces[field] = {"kind": "field", "field": field, "trace": tr}
        self._backfill(field)
        self.show_panel("plot")

    def _backfill(self, name: str) -> None:
        with self.store.lock:
            base = self.store.base
            rows = [
                (base + k, f, p)
                for k, (f, p) in enumerate(
                    zip(self.store.frames[-200000:] if False else self.store.frames, self.store.protocols, strict=True)
                )
            ]
        rows = rows[-200000:]
        spec = self.traces[name]
        spec["trace"].xs.clear()
        spec["trace"].ys.clear()
        self._feed_traces(rows, only=name)
        self.plot.update()

    def _feed_traces(self, rows, only: str | None = None) -> None:
        if not self.traces:
            return
        t0 = self.store.frames[0].timestamp if self.store.frames else 0.0
        for name, spec in self.traces.items():
            if only and name != only:
                continue
            tr = spec["trace"]
            if spec["kind"] == "raw":
                for _i, f, _p in rows:
                    b, n = spec["byte"], spec.get("width", 1)
                    if f.arbitration_id == spec["id"] and len(f.data) >= b + n:
                        tr.add(f.timestamp - t0, int.from_bytes(f.data[b : b + n], spec.get("order", "big")))
            else:
                field = spec["field"]
                for i, f, p in rows:
                    if p in ("CAN", "CAN FD") and not field.startswith(("can.", "frame.")):
                        continue
                    v = self.store.dissect(i).fields().get(field)
                    if v and isinstance(v[0], (int, float)) and not isinstance(v[0], bool):
                        tr.add(f.timestamp - t0, float(v[0]))
        self.plot.update()

    def _clear_traces(self) -> None:
        self.traces.clear()
        self.plot.clear()

    # ------------------------------------------------------------------ expert / diagnostics
    def _expert_refresh(self) -> None:
        t = theme.current()
        findings = self.expert.findings
        from PySide6.QtGui import QBrush, QColor

        colors = {"chat": t.muted, "note": t.obd, "warn": t.warn, "error": t.err}
        rank = {"chat": 0, "note": 1, "warn": 2, "error": 3}
        # Filling a table with sorting on moves rows while they are half written, so pause it.
        self.expert_table.setSortingEnabled(False)
        for k in range(self._expert_rows, len(findings)):
            f = findings[k]
            r = self.expert_table.rowCount()
            self.expert_table.insertRow(r)
            count = SortItem(str(f.count), f.count)
            for c, it in enumerate(
                (
                    SortItem(f.severity, rank.get(f.severity, 0)),
                    SortItem(f.group),
                    SortItem(str(f.frame + 1) if f.frame >= 0 else "", f.frame + 1 if f.frame >= 0 else ""),
                    count,
                    SortItem(f.summary),
                )
            ):
                if c == 0:
                    it.setForeground(QBrush(QColor(colors[f.severity])))
                self.expert_table.setItem(r, c, it)
            self._expert_counts.append(count)
        for item, f in zip(self._expert_counts, findings, strict=False):  # aggregated counts grow
            if item.key[1] != f.count:
                item.set_value(str(f.count), f.count)
        self._expert_rows = len(findings)
        self.expert_table.setSortingEnabled(True)
        s = self.expert.summary()
        self.docks["expert"].setWindowTitle(f"Expert  {s['error']}E {s['warn']}W {s['note']}N")

    def rescan_expert(self) -> None:
        self.expert = expmod.analyse_store(self.store, service.expert_config(self.settings))
        self.expert_table.setRowCount(0)
        self._expert_rows = 0
        self._expert_counts = []
        self._expert_refresh()
        score = expmod.score_ids(self.store, self.expert)
        if score is not None:
            self.statusBar().showMessage(
                f"IDS against labels: precision {score.precision:.3f}, recall {score.recall:.3f}, F1 {score.f1:.3f}",
                10000,
            )
        self.show_panel("expert")

    def refresh_transactions(self) -> None:
        rows = service.diagnostic_transactions(self.store)
        self.tx_table.setSortingEnabled(False)
        self.tx_table.setRowCount(len(rows))
        for r, t in enumerate(rows):
            lat = t["latency_ms"]
            items = (
                SortItem(str(t["request_frame"]), t["request_frame"]),
                SortItem(str(t["response_frame"] or ""), t["response_frame"] or ""),
                SortItem(f"{t['request_id']} > {t['response_id'] or '?'}"),
                SortItem(t["service"]),
                SortItem(f"{lat:.1f}" if lat is not None else "", lat if lat is not None else ""),
                SortItem(t["outcome"]),
            )
            for c, it in enumerate(items):
                self.tx_table.setItem(r, c, it)
        self.tx_table.setSortingEnabled(True)
        self.tx_table.resizeColumnsToContents()
        self.docks["transactions"].setWindowTitle(f"Diagnostics  {len(rows)}")

    # ------------------------------------------------------------------ analysis dialogs
    def show_infer(self, can_id: int | None) -> None:
        res = service.infer_signals(self.store, can_id, s=self.settings)
        rows = [
            {
                "id": r["id"],
                "kind": f["kind"],
                "byte": f["byte"],
                "start_bit": f["start_bit"],
                "bits": f["length"],
                "endian": "big" if f["big_endian"] else "little",
                "confidence": f["confidence"],
                "detail": f["detail"],
            }
            for r in res
            for f in r["fields"]
            if f["kind"] != "constant"
        ]
        dialogs.ResultsDialog(
            self,
            "Inferred fields",
            "Counters, checksums, flags and signals per identifier. Double-click to filter on the id.",
            rows,
            on_activate=lambda row: self._filter_to(f"can.id == {row['id']}"),
        ).exec()

    def diff_dialog(self) -> None:
        a, _ = QFileDialog.getOpenFileName(self, "Baseline capture (no action)", "", OPEN_FILTER)
        if not a:
            return
        b, _ = QFileDialog.getOpenFileName(self, "Action capture (performing the action)", "", OPEN_FILTER)
        if not b:
            return
        try:
            base, _ = service.open_capture(a, self.settings)
            act, _ = service.open_capture(b, self.settings)
        except (OSError, ValueError) as exc:
            QMessageBox.warning(self, "Diff", str(exc))
            return
        rows = service.diff_captures(base, act, 50)
        dialogs.ResultsDialog(
            self,
            "What changed during the action",
            f"{Path(a).name} vs {Path(b).name}",
            rows,
            ["id", "kind", "score", "bits", "new_values", "detail"],
        ).exec()

    def correlate_dialog(self) -> None:
        text, ok = QInputDialog.getText(
            self, "Correlate", "Reference: an OBD-II PID in hex (0C = RPM, 0D = speed) or a DBC signal name:", text="0C"
        )
        if not ok or not text.strip():
            return
        text = text.strip()
        try:
            pid = int(text, 16) if len(text) <= 2 else None
            res = service.correlate(self.store, pid, None if pid is not None else text)
        except ValueError as exc:
            QMessageBox.information(self, "Correlate", str(exc))
            return
        dialogs.ResultsDialog(
            self,
            "Correlation",
            f"{res['reference_samples']} reference samples. The top row is where the value most likely lives.",
            res["candidates"],
            ["summary", "r", "suggested_factor", "offset", "samples"],
            on_activate=lambda row: self._filter_to(f"can.id == {row['summary'].split()[0]}"),
        ).exec()

    def scan_dialog(self) -> None:
        """Actively probe the live source for ECUs and undocumented UDS services. Only available during a live capture."""
        if self.session is None or not self.session.running or not self.session.source.can_send:
            QMessageBox.information(
                self,
                "Diagnostic discovery",
                "Start a capture on a bus that can transmit first (the Virtual vehicle works without hardware). Discovery sends "
                "diagnostic requests on that bus and reports which ECUs, services, sessions and data identifiers answer.",
            )
            return
        src = self.session.source
        if (
            not src.virtual
            and QMessageBox.question(
                self,
                "Diagnostic discovery",
                f"{src.describe()} is a physical bus. Actively transmit diagnostic probes onto it?",
            )
            != QMessageBox.StandardButton.Yes
        ):
            return
        from ..core import scan as scanmod

        try:
            scanner = scanmod.DiagnosticScanner(
                src, scanmod.ScanConfig(rate=120), confirm_physical=not src.virtual
            ).arm()
        except scanmod.ScanError as exc:
            QMessageBox.warning(self, "Diagnostic discovery", str(exc))
            return
        QApplication.setOverrideCursor(Qt.CursorShape.WaitCursor)
        self.session.pause()  # take exclusive use of the source while probing
        try:
            report = scanmod.full_scan(scanner)
        finally:
            self.session.resume()
            QApplication.restoreOverrideCursor()
        rows = []
        for r in report.responders:
            rid = r.request_id
            svcs = ", ".join(f"{s.name.split()[0]}({s.response.split(':')[0]})" for s in report.services.get(rid, []))
            sess = " ".join(f"0x{x:02X}" for x in report.sessions.get(rid, []))
            dids = ", ".join(f"{d.to_dict()['did']}={d.text or d.value_hex}" for d in report.dids.get(rid, []))
            rows.append(
                {
                    "ECU": r.to_dict()["request_id"],
                    "responds": r.to_dict()["response_id"],
                    "services": svcs,
                    "sessions": sess,
                    "data identifiers": dids,
                }
            )
        if not rows:
            QMessageBox.information(
                self, "Diagnostic discovery", "No ECUs responded. Check the bitrate and that the bus is active."
            )
            return
        dialogs.ResultsDialog(
            self,
            "Diagnostic discovery",
            f"{len(rows)} ECU(s) found by probing {src.describe()}. State-changing services were not probed.",
            rows,
            ["ECU", "responds", "sessions", "services", "data identifiers"],
            on_activate=lambda row: self._filter_to(f"can.id == {row['ECU']} || can.id == {row['responds']}"),
        ).exec()

    def fingerprint_dialog(self) -> None:
        res = service.fingerprint(self.store, s=self.settings)
        dialogs.TextDialog(self, "Passive fingerprint (c0f format)", json.dumps(res["c0f"], indent=2)).exec()

    def stats_dialog(self) -> None:
        res = service.id_statistics(self.store, "", self.settings)
        dialogs.ResultsDialog(
            self,
            "Identifiers",
            f"{res['frames']:,} frames, {res['ids']} ids over {res['duration_s']:.2f} s. Bus load average "
            f"{res['busload_avg_pct']}%, peak {res['busload_peak_pct']}% at {res['bitrate']} bit/s (exact bit stuffing).",
            res["table"],
            ["id", "count", "share_pct", "rate_hz", "period_ms", "jitter_ms", "min_gap_ms", "dlc", "last_data"],
            on_activate=lambda row: self._filter_to(f"can.id == 0x{row['id']}"),
        ).exec()

    def busload_graph(self) -> None:
        from ..core.analysis.busload import load_series

        name = "bus load %"
        tr = self.plot.add_trace(name)
        tr.xs.clear()
        tr.ys.clear()
        for x, y in load_series(
            self.store.snapshot(), self.settings.get("capture.bitrate"), self.settings.get("capture.data_bitrate"), 0.1
        ):
            tr.add(x, y)
        self.plot.update()
        self.show_panel("plot")

    def export_inferred_dbc(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export inferred DBC", "inferred.dbc", "DBC (*.dbc)")
        if path:
            n = service.inferred_dbc(self.store, path, None, self.settings)
            self.statusBar().showMessage(f"Wrote {n} signals to {path}", 6000)

    def protocol_dialog(self, can_id: int | None) -> None:
        samples = self.store.snapshot()[-20000:]
        d = dialogs.ProtocolDialog(self, samples, can_id)
        d.applied.connect(self._protocol_applied)
        d.exec()

    def _protocol_applied(self, proto, path: str) -> None:
        if path:
            files = self.settings.get("dissect.protocol_files")
            if path not in files:
                self.settings.set("dissect.protocol_files", [*files, path])
            else:
                self.redissect()
        else:
            cfg = self.store.engine.config
            cfg.protocols = [p for p in cfg.protocols if p.name != proto.name] + [proto]
            self.store.reconfigure(cfg)
            self.filterbar.refresh_words()
            self.model.refresh()
        self.statusBar().showMessage(f"Protocol {proto.title} active: filter with {proto.name}.<field>", 6000)

    # ------------------------------------------------------------------ replay
    def replay_dialog(self) -> None:
        sel = [self.store.frame(i) for i in self._selected_indices()]
        view = [self.store.frame(i) for i in self.store.indices()]
        live = (
            self.session.source
            if self.session is not None and self.session.running and self.session.source.can_send
            else None
        )
        d = dialogs.ReplayDialog(self, self.store.snapshot(), view, sel, live)
        self.st_replay.setText("")
        d.exec()

    def bisect_dialog(self) -> None:
        from ..core.analysis.bisect import BisectSession
        from ..core.replay import Replayer, ReplayError

        frames = [self.store.frame(i) for i in self.store.indices()]
        live = (
            self.session.source
            if self.session is not None and self.session.running and self.session.source.can_send
            else None
        )
        if not frames or live is None:
            QMessageBox.information(
                self,
                "Replay bisect",
                "Open or record a capture that contains the action, then start a capture on the bus "
                "(or the Virtual vehicle) you want to replay onto. Bisect replays halves of the displayed frames onto that live source.",
            )
            return
        if (
            not live.virtual
            and QMessageBox.question(self, "Replay bisect", f"{live.describe()} is a physical bus. Replay onto it?")
            != QMessageBox.StandardButton.Yes
        ):
            return
        sess = BisectSession(frames, 8)
        while not sess.done:
            lo, hi = sess.next_range()
            try:
                Replayer(frames[lo:hi], live, 0.0 if live.virtual else 1.0, confirm_physical=True).arm().run()
            except ReplayError as exc:
                QMessageBox.warning(self, "Replay bisect", str(exc))
                return
            QApplication.processEvents()
            ans = QMessageBox.question(
                self,
                "Replay bisect",
                f"Replayed frames {lo + 1}-{hi} ({hi - lo}). Did the action happen?\n\n"
                f"About {sess.steps_left()} questions left.",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel,
            )
            if ans == QMessageBox.StandardButton.Cancel:
                return
            sess.answer(ans == QMessageBox.StandardButton.Yes)
        rows = [{"id": f"0x{i}", "frames in range": n} for i, n in sess.candidates()]
        dialogs.ResultsDialog(
            self, "Bisect result", f"The action lives in frames {sess.lo + 1}-{sess.hi} of the displayed list.", rows
        ).exec()

    # ------------------------------------------------------------------ misc UI
    def settings_dialog(self) -> None:
        dialogs.SettingsDialog(self, self.settings).exec()

    def show_panel(self, key: str) -> dict:
        d = self.docks.get(key)
        if d is None:
            raise ValueError(f"no panel {key!r}; panels: {', '.join(self.docks)}")
        d.show()
        d.raise_()
        return {"shown": key}

    def _toggle_scroll(self) -> None:
        self.settings.set("display.autoscroll", self.a_scroll.isChecked())

    def _toggle_theme(self) -> None:
        self.settings.set("display.theme", "paper" if self.settings.get("display.theme") == "graphite" else "graphite")

    def _font_step(self, d: int) -> None:
        self.settings.set("display.font_size", max(7, min(20, self.settings.get("display.font_size") + d)))

    def filter_help(self) -> None:
        from ..core import filter as f

        fields = "\n".join(f"  {k:<28} {FIELDS[k].kind:<6} {FIELDS[k].name}" for k in sorted(FIELDS))
        dialogs.TextDialog(self, "Display filters", (f.__doc__ or "") + "\nFields:\n" + fields).exec()

    def about(self) -> None:
        QMessageBox.about(
            self,
            "About Arbiter",
            f"<h3>Arbiter {__version__}</h3><p>CAN bus analyzer for vehicle security research.</p>"
            "<p>ISO-TP, UDS, OBD-II, J1939, CANopen, DBC and user-defined protocols; signal inference, capture diffing, correlation, "
            "passive fingerprinting, expert findings and replay. MIT licensed.</p>",
        )

    def _mcp_help(self) -> str:
        return (
            "Claude Code:\n  claude mcp add --scope user arbiter -- arbiter mcp --allow ~/captures\n\n"
            "With replay onto virtual buses:\n  claude mcp add --scope user arbiter -- arbiter mcp --allow ~/captures --allow-replay\n\n"
            "Any MCP client (JSON):\n"
            + dialogs.mcp_config_text()
            + "\n\nWhile this window is open, agents attach to it automatically "
            "(gui_status, gui_snapshot, gui_apply_filter, gui_select_frame, gui_annotate)."
        )

    # ------------------------------------------------------------------ agent bridge
    def _start_bridge(self) -> None:
        from ..bridge import BridgeServer

        try:
            self.bridge = BridgeServer(lambda cmd, args: self.invoker(lambda: self._bridge(cmd, args)))
            self.bridge.start()
        except OSError as exc:
            self.bridge = None
            self.statusBar().showMessage(f"Agent bridge unavailable: {exc}", 6000)
        self._agent_state()

    def _agent_state(self) -> None:
        if self.bridge is None:
            self.agent_state.setText("Agent bridge is off (Settings > Agents).")
        else:
            self.agent_state.setText(
                f"Agents can attach to this window (127.0.0.1:{self.bridge.port}, token-protected, this user only). "
                "Their tool calls appear below."
            )

    def _bridge(self, cmd: str, args: dict[str, Any]) -> Any:
        if cmd == "status":
            cur = self.table.currentIndex()
            return {
                "name": self.capture_path or self.store.name,
                "frames": self.store.count,
                "displayed": self.model.rowCount(),
                "display_filter": self.store.display_filter,
                "selected_frame": self.model.abs_index(cur.row()) + 1 if cur.isValid() else None,
                "capturing": bool(self.session and self.session.running),
                "source": self.session.source.describe() if self.session else None,
                "notes": {str(i + 1): n for i, n in self.model.notes.items()},
            }
        if cmd == "snapshot":
            from ..core.formats.candump import format_line

            frames = self.store.snapshot()[-int(args.get("max_frames", 500000)) :]
            return {"name": self.capture_path or self.store.name, "lines": [format_line(f) for f in frames]}
        if cmd == "apply_filter":
            text = str(args.get("text", ""))
            if compile_error(text):
                raise ValueError(compile_error(text))
            self._filter_to(text)
            return {"applied": text}
        if cmd == "select_frame":
            n = int(args["number"])
            if not self.select_frame(n):
                raise ValueError(f"frame {n} is not in the window's capture")
            return {"selected": n}
        if cmd == "annotate":
            n = int(args["number"])
            if not self.store.base <= n - 1 < len(self.store):
                raise ValueError(f"frame {n} is not in the window's capture")
            self.add_note(n - 1, str(args.get("note", "")), "agent")
            self.show_panel("notes")
            return {"annotated": n}
        if cmd == "show":
            return self.show_panel(str(args.get("panel", "")))
        if cmd == "agent_activity":
            stamp = time.strftime("%H:%M:%S", time.localtime(args.get("time", time.time())))
            self.agent_log.addItem(f"{stamp}  {args.get('tool')}  {json.dumps(args.get('args', {}))[:160]}")
            self.agent_log.scrollToBottom()
            return {"logged": True}
        raise ValueError(f"unknown bridge command {cmd!r}")

    def closeEvent(self, e) -> None:
        if not self._confirm_discard():
            e.ignore()
            return
        self._cancel_load()
        self._save_ui_state()
        self.timer.stop()  # a closed window must not keep ticking against models that are being torn down
        self.stop_capture()
        if self.bridge is not None:
            self.bridge.stop()
            self.bridge = None
        super().closeEvent(e)

    # ------------------------------------------------------------------ remembered UI state
    def _restore_ui_state(self) -> None:
        from PySide6.QtCore import QByteArray

        try:
            if self.ui["geometry"]:
                self.restoreGeometry(QByteArray.fromBase64(self.ui["geometry"].encode()))
            if self.ui["dock_state"]:
                self.restoreState(QByteArray.fromBase64(self.ui["dock_state"].encode()))
        except (TypeError, ValueError):
            pass
        self.filterbar.set_saved(self.ui["saved_filters"])
        self.filterbar.set_history(self.ui["filter_history"])

        def persist_saved(saved: list) -> None:
            self.ui["saved_filters"] = saved
            self.ui.save()

        self.filterbar.on_saved_changed = persist_saved

    def _save_ui_state(self) -> None:
        self.ui["geometry"] = bytes(self.saveGeometry().toBase64()).decode()
        self.ui["dock_state"] = bytes(self.saveState().toBase64()).decode()
        self.ui["filter_history"] = self.filterbar.history[:20]
        self.ui.save()

    def _fill_recent(self) -> None:
        self.recent_menu.clear()
        files = [p for p in self.ui["recent_files"] if Path(p).exists()]
        for p in files:
            self.recent_menu.addAction(p, lambda p=p: self.open_file(p))
        if not files:
            a = self.recent_menu.addAction("No recent captures")
            a.setEnabled(False)
        else:
            self.recent_menu.addSeparator()
            self.recent_menu.addAction("Clear list", lambda: (self.ui.__setitem__("recent_files", []), self.ui.save()))

    # ------------------------------------------------------------------ navigation and copying
    def _current_abs(self) -> int | None:
        cur = self.table.currentIndex()
        return self.model.abs_index(cur.row()) if cur.isValid() else None

    def _jump_same_id(self, step: int) -> None:
        idx = self._current_abs()
        if idx is None:
            return
        key = self.store.frame(idx)
        target = (key.arbitration_id, key.extended)
        row = self.table.currentIndex().row() + step
        n = self.model.rowCount()
        while 0 <= row < n:
            f = self.store.frame(self.model.abs_index(row))
            if (f.arbitration_id, f.extended) == target:
                self.select_frame(self.model.abs_index(row) + 1)
                return
            row += step
        self.statusBar().showMessage(
            f"No {'later' if step > 0 else 'earlier'} frame with id 0x{key.id_str()} in the list", 3000
        )

    def _jump_note(self, step: int) -> None:
        notes = sorted(self.model.notes)
        if not notes:
            self.statusBar().showMessage("No notes in this capture", 3000)
            return
        cur = self._current_abs()
        if cur is None:
            target = notes[0] if step > 0 else notes[-1]
        else:
            later = [i for i in notes if (i > cur if step > 0 else i < cur)]
            target = (later[0] if step > 0 else later[-1]) if later else (notes[0] if step > 0 else notes[-1])
        self.select_frame(target + 1)

    def _jump_edge(self, which: int) -> None:
        n = self.model.rowCount()
        if n:
            self.select_frame(self.model.abs_index(0 if which == 0 else n - 1) + 1)

    def _copy(self, kind: str) -> None:
        from ..core.formats.candump import format_line

        idx = self._selected_indices()
        if kind == "tree":
            lines: list[str] = []

            def walk(item, depth: int) -> None:
                lines.append("    " * depth + item.text(0))
                for k in range(item.childCount()):
                    walk(item.child(k), depth + 1)

            for k in range(self.tree.topLevelItemCount()):
                walk(self.tree.topLevelItem(k), 0)
            text = "\n".join(lines)
        elif kind == "log":
            text = "\n".join(format_line(self.store.frame(i)) for i in idx)
        else:
            rows = []
            for i in idx:
                f, proto, info = self.store.summary(i)
                rows.append(
                    f"{i + 1}\t{f.timestamp:.6f}\t{f.channel}\t{f.id_str()}\t{proto}\t{f.dlc}\t{f.data_hex()}\t{info}"
                )
            text = "\n".join(rows)
        if text:
            QApplication.clipboard().setText(text)
            self.statusBar().showMessage(
                f"Copied {len(idx) if kind != 'tree' else 'protocol tree'}{' frame(s)' if kind != 'tree' else ''}", 2500
            )

    def keyPressEvent(self, e) -> None:
        if e.key() == Qt.Key.Key_Escape and self._loader is not None:
            self._load_cancel.set()
            return
        super().keyPressEvent(e)


def filter_expr(abbrev: str, value: Any) -> str:
    if value is None or value is True:
        return abbrev
    if isinstance(value, bool):
        return abbrev if value else f"!{abbrev}"
    if isinstance(value, bytes):
        return f"{abbrev} == {value.hex(':')}" if value else abbrev
    if isinstance(value, int):
        return (
            f"{abbrev} == 0x{value:x}"
            if abbrev.endswith(("id", "sid", "pid", "did", "nrc", "rejected_sid")) or abbrev == "can.id"
            else f"{abbrev} == {value}"
        )
    if isinstance(value, float):
        return f"{abbrev} == {value:g}"
    return f'{abbrev} == "{value}"'


__all__ = ["MainWindow", "filter_expr"]
