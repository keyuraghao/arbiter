from __future__ import annotations

import os
import time

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")
from PySide6.QtWidgets import QApplication


@pytest.fixture(scope="module")
def app():
    return QApplication.instance() or QApplication([])


def spin(app, seconds):
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        time.sleep(0.005)


def wait_until(app, cond, timeout=5.0):
    """Process events until `cond()` holds. Slow CI runners (Windows above all) deliver queued events late."""
    end = time.time() + timeout
    while not cond() and time.time() < end:
        app.processEvents()
        time.sleep(0.005)
    return cond()


@pytest.fixture
def win(app, isolated_settings):
    from arbiter.gui import theme
    from arbiter.gui.main_window import MainWindow

    isolated_settings.set("mcp.gui_bridge", False)
    isolated_settings.set("display.confirm_discard", False)
    theme.apply(app, "graphite", 10)
    w = MainWindow(isolated_settings)
    w.show()
    yield w
    w.close()


def test_live_capture_filter_select_and_panels(app, win):
    win.start_capture("sim:?seed=2")
    spin(app, 3)
    assert (win.store.count > 1000 and win.model.rowCount() == win.store.count) or win.model.rowCount() > 1000
    assert len(win.busmap.model.map.ids) > 20
    win.apply_filter("uds || obd")
    assert wait_until(app, lambda: 0 < win.model.rowCount() < win.store.count)
    assert win.select_frame(win.model.abs_index(0) + 1)
    assert win.tree.topLevelItemCount() >= 3
    win.stop_capture()
    assert not win.session.running


def test_settings_apply_live(app, win, isolated_settings):
    from arbiter.gui import theme
    from arbiter.gui.dialogs import SettingsDialog

    d = SettingsDialog(win, isolated_settings)
    w, err = d.widgets["display.theme"]
    w.setCurrentText("paper")
    assert wait_until(app, lambda: theme.current().name == "paper")
    w2, err2 = d.widgets["dissect.isotp_ids"]
    w2.setText("7E0, ZZ")
    w2.editingFinished.emit()
    assert "not hex" in err2.text() or err2.text()
    isolated_settings.set("display.time_format", "absolute")  # external change mirrors into the dialog
    assert wait_until(app, lambda: d.widgets["display.time_format"][0].currentText() == "absolute")
    assert wait_until(app, lambda: win.model.time_format == "absolute")
    d.done(0)


def test_dissection_settings_redissect(app, win, isolated_settings, tmp_path):
    from arbiter.core import formats
    from arbiter.core.frame import parse_compact

    p = tmp_path / "c.log"
    formats.save(p, [parse_compact("705#05", 0), parse_compact("000#0105", 0.1)])
    win.open_file(str(p), wait=True)
    assert win.store.protocols == ["CAN", "CAN"]
    isolated_settings.set("dissect.canopen", True)
    assert wait_until(app, lambda: win.store.protocols == ["CANopen", "CANopen"])


def test_protocol_builder_validates_and_previews(app, win):
    from arbiter.core.frame import parse_compact
    from arbiter.gui.dialogs import ProtocolDialog

    d = ProtocolDialog(win, [parse_compact("123#1F4003", 0)], 0x123)
    spin(app, 0.4)
    assert d.proto is not None and d.preview.rowCount() == 1
    d.editor.setPlainText("{broken")
    spin(app, 0.4)
    assert d.proto is None and "JSON" in d.status.text()


def test_replay_dialog_arm_flow(app, win):
    from arbiter.core.sources.simulator import VehicleSimulator
    from arbiter.gui.dialogs import ReplayDialog

    target = VehicleSimulator(diagnostics=False, drive=False)
    target.open()
    unlock = [f for f in VehicleSimulator(diagnostics=False, drive=False).generate(0.3) if f.arbitration_id == 0x19B][
        :1
    ]
    unlock[0] = unlock[0].__class__(0, 0x19B, b"\x00\x00\x80\x00\x00\x00")
    d = ReplayDialog(win, unlock, unlock, unlock, target)
    assert not d.go.isEnabled()
    d.arm.setChecked(True)
    assert d.go.isEnabled()
    d.go.click()
    spin(app, 0.5)
    assert d.rep.status.sent == 1 and target.state.doors_locked == 0
    assert not d.arm.isChecked()  # arming is single use


def test_agent_bridge_drives_window(app, win, isolated_settings, tmp_path):
    import threading

    from arbiter.mcp.workspace import Workspace

    win._start_bridge()
    win.start_capture("sim:?seed=4")
    spin(app, 1.5)
    ws = Workspace([str(tmp_path)])
    results = {}

    def agent():
        results["status"] = ws.gui_status()
        results["filter"] = ws.gui_call("apply_filter", text="obd")
        results["note"] = ws.gui_call("annotate", number=1, note="first frame")
        results["snap"] = ws.gui_snapshot_entry().store.count

    t = threading.Thread(target=agent)
    t.start()
    while t.is_alive():
        app.processEvents()
        time.sleep(0.005)
    assert results["status"]["attached"] and results["note"] == {"annotated": 1} and results["snap"] > 100
    assert win.model.notes[0] == "first frame" and win.store.display_filter == "obd"
    win.bridge.stop()


def test_icons_and_plot_render(app):
    from PySide6.QtCore import QSize

    from arbiter.gui import icons
    from arbiter.gui.widgets.plot import PlotWidget

    for name in icons.DRAW:
        assert not icons.icon(name).pixmap(QSize(48, 48)).isNull()
    p = PlotWidget()
    tr = p.add_trace("rpm")
    for i in range(5000):
        tr.add(i * 0.01, i % 300)
    p.resize(600, 300)
    assert not p.grab().isNull()


def test_streaming_open_navigation_copy_and_recent(app, win, tmp_path):
    from arbiter.core import formats
    from arbiter.core.sources.simulator import VehicleSimulator

    p = tmp_path / "big.pcapng"
    formats.save(p, VehicleSimulator(seed=3).generate(30))
    win.open_file(str(p))
    for _ in range(400):  # frames stream in while the UI keeps ticking
        spin(app, 0.01)
        if win._loader is None:
            break
    assert win._loader is None and win.store.count > 20000 and win.model.rowCount() == win.store.count
    assert str(p) in win.ui["recent_files"]
    win.select_frame(1)
    first = win.store.frame(0)
    win._jump_same_id(1)
    assert win.store.frame(win._current_abs()).arbitration_id == first.arbitration_id and win._current_abs() > 0
    win._jump_edge(-1)
    assert win._current_abs() == win.store.count - 1
    win.add_note(10, "here", "you")
    win.add_note(500, "and here", "you")
    win.select_frame(1)
    win._jump_note(1)
    assert win._current_abs() == 10
    win._jump_note(1)
    assert win._current_abs() == 500
    win.select_frame(11)
    win._copy("text")
    assert QApplication.clipboard().text().startswith("11\t")
    win._copy("tree")
    assert "Controller Area Network" in QApplication.clipboard().text()


def test_save_clears_dirty_and_ui_state_persists(app, win, tmp_path, isolated_settings):
    from arbiter.gui.main_window import MainWindow

    win.start_capture("sim:?seed=1")
    spin(app, 0.5)
    win.stop_capture()
    assert win.dirty
    out = tmp_path / "saved.pcapng"
    assert win._write(str(out), False) and not win.dirty and win.saved_path == str(out)
    win.filterbar.set_saved([{"name": "diag", "filter": "uds || obd"}])
    win.ui["saved_filters"] = win.filterbar.saved
    win._save_ui_state()
    w2 = MainWindow(isolated_settings)
    assert [e["filter"] for e in w2.filterbar.saved] == ["uds || obd"] and str(out) in w2.ui["recent_files"]
    w2.close()


def test_open_missing_and_corrupt_files(app, win, tmp_path, monkeypatch):
    from PySide6.QtWidgets import QMessageBox

    shown = []
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **k: shown.append(a[2]))
    win.open_file(str(tmp_path / "nope.log"))
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 4)
    win.open_file(str(bad), wait=True)
    assert len(shown) == 2 and "does not exist" in shown[0] and "Cannot read" in shown[1]


def test_bus_map_sorts_numerically(app, win):
    from PySide6.QtCore import Qt

    win.start_capture("sim:?seed=2")
    spin(app, 1.5)
    win.busmap.tick()
    view = win.busmap.view
    view.sortByColumn(1, Qt.SortOrder.DescendingOrder)
    counts = [view.model().index(r, 1).data(Qt.ItemDataRole.UserRole).count for r in range(view.model().rowCount())]
    assert counts == sorted(counts, reverse=True) and len(counts) > 10


def test_packet_list_header_click_toggles_sort(app, win):
    from PySide6.QtCore import QPoint, Qt
    from PySide6.QtTest import QTest

    from arbiter.gui.models import C_ID, C_NO

    win.start_capture("sim:?seed=2")
    spin(app, 1.0)
    win.stop_capture()
    win.model.refresh()
    m, h = win.model, win.table.horizontalHeader()

    def click(col):
        QTest.mouseClick(h.viewport(), Qt.MouseButton.LeftButton, pos=QPoint(h.sectionViewportPosition(col) + 5, 5))

    def numbers():
        return [m.abs_index(r) for r in range(m.rowCount())]

    assert numbers() == sorted(numbers())
    win.select_frame(m.abs_index(7) + 1)
    picked = m.abs_index(win.table.currentIndex().row())
    click(C_NO)
    assert h.sortIndicatorOrder() == Qt.SortOrder.DescendingOrder and numbers() == sorted(numbers(), reverse=True)
    click(C_NO)
    assert numbers() == sorted(numbers())
    click(C_ID)
    ids = [win.store.frame(i).arbitration_id for i in numbers()]
    assert ids == sorted(ids)
    assert m.abs_index(win.table.currentIndex().row()) == picked  # the selection follows its frame
    click(C_ID)
    ids = [win.store.frame(i).arbitration_id for i in numbers()]
    assert ids == sorted(ids, reverse=True)
    assert win.select_frame(picked + 1) and m.abs_index(win.table.currentIndex().row()) == picked


def test_expert_and_results_tables_sort_numbers_as_numbers(app):
    from PySide6.QtCore import Qt
    from PySide6.QtWidgets import QTableWidget

    from arbiter.gui.dialogs import ResultsDialog

    d = ResultsDialog(None, "t", "", [{"n": 9}, {"n": 10}, {"n": ""}, {"n": 2}])
    table = d.findChild(QTableWidget)
    table.sortByColumn(0, Qt.SortOrder.AscendingOrder)
    assert [table.item(r, 0).text() for r in range(4)] == ["2", "9", "10", ""]
    table.sortByColumn(0, Qt.SortOrder.DescendingOrder)
    assert [table.item(r, 0).text() for r in range(4)] == ["", "10", "9", "2"]


def test_gui_version_flag(capsys):
    from arbiter.gui.app import main

    assert main(["--version"]) == 0 and "arbiter-gui" in capsys.readouterr().out


def test_settings_reload_ignores_half_written_file(app, win, isolated_settings):
    isolated_settings.set("display.time_format", "absolute")
    spin(app, 0.1)
    path = isolated_settings.path
    path.write_text('{"display.time_for')  # the watcher can fire while another process is mid-write
    win._settings_file_changed(str(path))
    assert isolated_settings.get("display.time_format") == "absolute"
    path.write_text('{"display.time_format": "delta"}')  # a complete file with only one key changes only that key
    win._settings_file_changed(str(path))
    assert (
        isolated_settings.get("display.time_format") == "delta" and isolated_settings.get("capture.bitrate") == 500000
    )


def test_scan_dialog_discovers_on_live_sim(app, win, monkeypatch):
    from arbiter.gui import dialogs

    captured = {}
    monkeypatch.setattr(dialogs.ResultsDialog, "exec", lambda self: captured.setdefault("rows", self.rows))
    win.start_capture("sim:?drive=0&diag=0")
    spin(app, 1.0)
    win.scan_dialog()
    ecus = {r["ECU"] for r in captured.get("rows", [])}
    assert {"0x737", "0x7DF", "0x7E0"} <= ecus
    win.stop_capture()


def test_scan_dialog_needs_a_transmitting_source(app, win, monkeypatch):
    from arbiter.gui import main_window

    shown = []
    monkeypatch.setattr(main_window.QMessageBox, "information", lambda *a, **k: shown.append(a[2]))
    win.scan_dialog()  # no capture running
    assert shown and "transmit" in shown[0]
