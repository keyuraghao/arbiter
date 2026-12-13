"""Load and throughput tests. Run with: pytest -m stress -s"""

from __future__ import annotations

import os
import sys
import threading
import time

import pytest

from arbiter.core import formats
from arbiter.core.capture import CaptureStore
from arbiter.core.sources.simulator import VehicleSimulator
from conftest import needs_vcan, run_in_netns

pytestmark = pytest.mark.stress


def rss_mb() -> float:
    """Peak resident memory in MB (0 where the platform does not expose it cheaply)."""
    try:
        import resource
    except ImportError:  # Windows
        return 0.0
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024


@pytest.fixture(scope="module")
def million(tmp_path_factory):
    sim = VehicleSimulator(seed=11)
    frames = []
    while len(frames) < 1_000_000:
        frames.extend(sim.generate(10.0))
    frames = frames[:1_000_000]
    path = tmp_path_factory.mktemp("big") / "million.log"
    formats.save(path, frames)
    return path


def test_ingest_one_million_frames(million):
    before = rss_mb()
    t0 = time.perf_counter()
    store = CaptureStore.from_file(million)
    dt = time.perf_counter() - t0
    grew = rss_mb() - before
    print(
        f"\n  ingest 1,000,000 frames from candump log: {dt:.1f} s ({1e6 / dt:,.0f} frames/s), peak RSS +{grew:.0f} MB"
    )
    assert store.count == 1_000_000
    assert dt < 30 and grew < 2500
    t0 = time.perf_counter()
    n = len(store.select("can.id == 0x110"))
    base = time.perf_counter() - t0
    t0 = time.perf_counter()
    m = len(store.select("uds.nrc || obd.vin"))
    deep = time.perf_counter() - t0
    print(
        f"  filter on base field: {base:.2f} s ({1e6 / base:,.0f} frames/s, {n} hits); on dissected fields: {deep:.1f} s ({m} hits)"
    )
    assert base < 5 and deep < 10


def test_live_ring_buffer_stays_bounded():
    from arbiter.core.session import CaptureSession

    store = CaptureStore(max_frames=5_000)
    sess = CaptureSession("sim:?seed=3", store).start()
    start_rss = rss_mb()
    time.sleep(20)
    sess.stop()
    print(
        f"\n  20 s live sim: {len(store):,} frames seen, {store.count:,} kept, RSS growth {rss_mb() - start_rss:.0f} MB, error={sess.error!r}"
    )
    assert store.count <= 5_000 and len(store) > 15_000 and not sess.error


def test_gui_one_million_rows(million):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    pytest.importorskip("PySide6")
    from PySide6.QtWidgets import QApplication

    from arbiter.core.settings import settings
    from arbiter.gui.main_window import MainWindow

    app = QApplication.instance() or QApplication([])
    s = settings()
    s.set("mcp.gui_bridge", False)
    s.set("display.confirm_discard", False)
    w = MainWindow(s)
    w.show()
    t0 = time.perf_counter()
    w.open_file(str(million), wait=True)
    load = time.perf_counter() - t0
    times = []
    for row in (0, 250_000, 500_000, 999_999):
        t0 = time.perf_counter()
        w.table.scrollTo(w.model.index(row, 0))
        w.table.selectRow(row)
        app.processEvents()
        w.table.viewport().repaint()
        times.append((time.perf_counter() - t0) * 1000)
    t0 = time.perf_counter()
    for _ in range(50):
        w._tick()
    tick = (time.perf_counter() - t0) / 50 * 1000
    print(
        f"\n  GUI: open 1M frames {load:.1f} s; jump+select+repaint {', '.join(f'{x:.0f}' for x in times)} ms; idle tick {tick:.2f} ms"
    )
    assert max(times) < 500 and tick < 50
    w.close()


@needs_vcan
def test_socketcan_saturation_no_drops():
    code = r"""
import socket, struct, threading, time
from arbiter.core.capture import CaptureStore
from arbiter.core.session import CaptureSession
store = CaptureStore(max_frames=10_000_000)
sess = CaptureSession("vcan0", store).start()
N = 300_000
s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW); s.bind(("vcan0",))
t0 = time.perf_counter()
for i in range(N):
    while True:
        try:
            s.send(struct.pack("=IB3x8s", 0x100 + (i % 64), 8, i.to_bytes(8, "little"))); break
        except BlockingIOError:
            time.sleep(0)
send_dt = time.perf_counter() - t0
deadline = time.time() + 30
while store.count < N and time.time() < deadline:
    time.sleep(0.1)
sess.stop()
seq = [int.from_bytes(f.data, "little") for f in store.frames]
print(f"SENT {N} in {send_dt:.2f}s ({N/send_dt:,.0f}/s) CAPTURED {store.count} INORDER {seq == sorted(seq)} ERR {sess.error!r}")
"""
    r = run_in_netns(code, timeout=180)
    print("\n  " + r.stdout.strip())
    assert "CAPTURED 300000 INORDER True" in r.stdout, r.stdout + r.stderr


def test_parallel_mcp_workspace_calls(tmp_path):
    from arbiter.mcp.workspace import Workspace

    ws = Workspace([str(tmp_path)])
    cid = ws.simulate(60, seed=5)["capture_id"]
    errors: list[BaseException] = []

    def worker(k):
        try:
            for _ in range(5):
                ws.list_frames(cid, ["uds", "obd", "can.id == 0x110", ""][k % 4], 0, 100)
                ws.id_statistics(cid)
                ws.expert(cid)
                ws.infer(cid, "1A0")
                ws.transactions(cid)
        except BaseException as exc:
            errors.append(exc)

    t0 = time.perf_counter()
    threads = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    print(
        f"\n  8 agents x 25 heavy tool calls on a 60 s capture: {time.perf_counter() - t0:.1f} s, errors={len(errors)}"
    )
    assert not errors and time.perf_counter() - t0 < 60


def test_replay_timing_accuracy_high_rate():
    from arbiter.core.replay import Replayer
    from arbiter.core.sources.base import Source

    stamps: list[float] = []

    class Sink(Source):
        kind, virtual, can_send = "sink", True, True

        def send(self, frame):
            stamps.append(time.perf_counter())

    frames = VehicleSimulator(seed=2).generate(5.0)
    Replayer(frames, Sink("s"), speed=1.0, max_rate=20000).arm().run()
    t0c, t0w = frames[0].timestamp, stamps[0]
    err = sorted(abs((w - t0w) - (f.timestamp - t0c)) * 1000 for f, w in zip(frames, stamps, strict=True))
    p50, p99, worst = err[len(err) // 2], err[int(len(err) * 0.99)], err[-1]
    print(
        f"\n  replay {len(frames)} frames over 5 s: schedule error p50 {p50:.3f} ms, p99 {p99:.3f} ms, max {worst:.2f} ms"
    )
    assert p99 < 5
