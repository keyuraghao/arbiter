"""Regenerate docs/screenshots and the app icons from the real application.

    xvfb-run -a -s "-screen 0 1920x1200x24" python scripts/make_screenshots.py

Runs entirely against the built-in virtual vehicle with a temporary settings directory, so the output is reproducible.
"""

from __future__ import annotations

import os
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "docs" / "screenshots"
os.environ["ARBITER_CONFIG_DIR"] = tempfile.mkdtemp(prefix="arbiter-shots-")

from PySide6.QtCore import QSize
from PySide6.QtWidgets import QApplication

app = QApplication(sys.argv)

from arbiter.core import formats, service
from arbiter.core.settings import settings
from arbiter.gui import dialogs, icons, theme
from arbiter.gui.main_window import MainWindow


def spin(seconds: float) -> None:
    end = time.time() + seconds
    while time.time() < end:
        app.processEvents()
        time.sleep(0.005)


def shot(widget, name: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    spin(0.3)
    widget.grab().save(str(OUT / f"{name}.png"))
    print("wrote", OUT / f"{name}.png")


def icons_out() -> None:
    res = ROOT / "src" / "arbiter" / "resources"
    for size in (16, 32, 48, 64, 128, 256, 512):
        pm = icons.app_icon().pixmap(QSize(size, size))
        pm.save(str(res / f"icon-{size}.png"))
    icons.app_icon().pixmap(QSize(256, 256)).save(str(ROOT / "docs" / "icon.png"))
    print("wrote icons")


def main() -> None:
    s = settings()
    s.set("mcp.gui_bridge", False)
    s.set("display.confirm_discard", False)
    s.set("display.font_size", 10)
    theme.apply(app, "graphite", 10)
    icons_out()
    w = MainWindow(s)
    w.resize(1680, 1000)
    w.show()
    # 1. live virtual vehicle, UDS/OBD filter, VIN frame selected, bus map visible
    w.start_capture("sim:?seed=7")
    spin(14)
    w.apply_filter("uds || obd")
    spin(0.5)
    vin = next((i for i in w.store.indices() if "VIN 1G1" in w.store.summary(i)[2]), None)
    if vin is not None:
        w.select_frame(vin + 1)
        top = w.tree.topLevelItem(w.tree.topLevelItemCount() - 1)
        if top is not None and top.childCount() > 4:
            w.tree.setCurrentItem(top.child(4))  # the VIN field: its bytes light up in the reassembled tab
    w.show_panel("busmap")
    w.show_panel("transactions")
    w.refresh_transactions()
    shot(w, "main")
    # 2. raw traffic, bus map lighting up, plot of the RPM bytes
    w.apply_filter("")
    w.a_scroll.setChecked(True)
    w.add_raw_trace(0x110, 1, 2)
    w.add_raw_trace(0x244, 3, 2)
    spin(4)
    shot(w, "live")
    # 3. virtual vehicle cluster after unlocking doors
    w._sim_control("doors", 0b0101)
    w._sim_control("turn_left", True)
    w.show_panel("simulator")
    w.show_panel("expert")
    spin(1.2)
    shot(w.docks["simulator"].widget(), "cluster")
    w.stop_capture()
    # 4. expert findings on an injection attack capture
    from arbiter.core.sources.simulator import VehicleSimulator

    path = Path(os.environ["ARBITER_CONFIG_DIR"]) / "attack.pcapng"
    formats.save(path, VehicleSimulator(seed=9, attack="injection").generate(25))
    w.open_file(str(path), wait=True)
    w.rescan_expert()
    w.apply_filter('frame.label == "T" || can.id == 0x244')
    spin(0.5)
    first_attack = next(i for i in w.store.indices() if w.store.frame(i).label == "T")
    w.select_frame(first_attack + 1)
    w.show_panel("busmap")
    shot(w, "expert")
    # 5. paper theme
    s.set("display.theme", "paper")
    spin(0.5)
    shot(w, "paper")
    s.set("display.theme", "graphite")
    spin(0.3)
    # 6. dialogs
    d = dialogs.SettingsDialog(w, s)
    d.resize(900, 640)
    d.nav.setCurrentRow(2)
    d.show()
    shot(d, "settings")
    d.close()
    p = dialogs.ProtocolDialog(w, w.store.snapshot()[-5000:], 0x19B)
    import json

    spec = {
        "name": "body",
        "title": "Body bus",
        "messages": [
            {
                "name": "Doors",
                "id": "0x19B",
                "mask": "0x7FF",
                "summary": "{locks} (raw {lockbits})",
                "fields": [
                    {
                        "name": "locks",
                        "start_bit": 16,
                        "length": 4,
                        "values": {"15": "all locked", "0": "all unlocked"},
                    },
                    {"name": "lockbits", "start_bit": 16, "length": 4},
                    {"name": "present", "start_bit": 23, "length": 1},
                ],
            }
        ],
    }
    p.editor.setPlainText(json.dumps(spec, indent=2))
    p.resize(1100, 640)
    p.show()
    spin(0.6)
    shot(p, "protocol-builder")
    p.close()
    frames = w.store.snapshot()
    r = dialogs.ReplayDialog(w, frames, frames[:200], frames[:12], None)
    r.show()
    shot(r, "replay")
    r.close()
    res = service.correlate(w.store, 0x0C)
    c = dialogs.ResultsDialog(
        w,
        "Correlation",
        f"{res['reference_samples']} reference samples (OBD-II PID 0x0C answers). The top row is where engine RPM lives.",
        res["candidates"],
        ["summary", "r", "suggested_factor", "offset", "samples"],
    )
    c.resize(1100, 420)
    c.show()
    shot(c, "correlate")
    c.close()
    w.close()


if __name__ == "__main__":
    main()
    app.quit()
