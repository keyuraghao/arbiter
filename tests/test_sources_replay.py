from __future__ import annotations

import socket
import threading
import time

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arbiter.core import formats
from arbiter.core.capture import CaptureStore
from arbiter.core.frame import Frame
from arbiter.core.replay import Replayer, ReplayError
from arbiter.core.session import CaptureSession
from arbiter.core.sources import SourceError, open_source, slcan, socketcand
from arbiter.core.sources.base import Source
from arbiter.core.sources.simulator import VehicleSimulator
from conftest import needs_vcan, run_in_netns


@pytest.mark.parametrize(
    "frame",
    [
        Frame(0, 0x123, b"\x11\x22"),
        Frame(0, 0x1ABCDEF0, b"", extended=True),
        Frame(0, 0x7FF, b"\x01" * 8),
        Frame(0, 0x321, b"", remote=True, dlc=4),
        Frame(0, 0x123, bytes(range(12)), fd=True, brs=True),
        Frame(0, 0x18DA10F1, bytes(64), extended=True, fd=True),
    ],
)
def test_slcan_roundtrip(frame):
    line = slcan.format_frame(frame)
    assert line.endswith("\r")
    back = slcan.parse_line(line[:-1], 0, "s")
    assert (back.arbitration_id, back.extended, back.remote, back.fd, back.data) == (
        frame.arbitration_id,
        frame.extended,
        frame.remote,
        frame.fd,
        frame.data,
    )


@settings(max_examples=1000, deadline=None)
@given(line=st.text(max_size=40))
def test_slcan_parser_never_raises(line):
    slcan.parse_line(line, 0)


def test_slcan_rejects_bad_bitrate():
    with pytest.raises(SourceError):
        slcan.SlcanSource("slcan:x", "/dev/null", 12345)


def test_slcan_listen_only_refuses_to_send():
    s = slcan.SlcanSource("slcan:x", "/dev/null")
    assert not s.can_send
    with pytest.raises(SourceError, match="listen-only"):
        s.send(Frame(0, 1, b""))


def test_socketcand_parser_handles_fragments_and_errors():
    frames, rest, errs = socketcand.parse_messages(
        "< frame 123 1.5 1122 >< frame 1ABCDEF0 2.000001 >< error bus off >< frame 7", "c"
    )
    assert [(f.arbitration_id, f.data, f.extended) for f in frames] == [
        (0x123, b"\x11\x22", False),
        (0x1ABCDEF0, b"", True),
    ]
    assert rest == "< frame 7" and errs == ["bus off"]


def _fake_socketcand(port_box: list, frames: list[str], received: list[str]) -> threading.Thread:
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port_box.append(srv.getsockname()[1])

    def run():
        conn, _ = srv.accept()
        conn.sendall(b"< hi >")
        buf = b""
        while b"< open can0 >" not in buf:
            buf += conn.recv(100)
        conn.sendall(b"< ok >")
        while b"< rawmode >" not in buf:
            buf += conn.recv(100)
        conn.sendall(b"< ok >")
        for f in frames:
            conn.sendall(f.encode())
            time.sleep(0.01)
        conn.settimeout(1.0)
        try:
            while True:
                data = conn.recv(1000)
                if not data:
                    break
                received.append(data.decode())
        except OSError:
            pass
        conn.close()
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t


def test_socketcand_end_to_end():
    port: list = []
    received: list[str] = []
    _fake_socketcand(port, ["< frame 7E8 1.0 03410D00 >", "< frame 18FEF100 1.1 FF00 >"], received)
    src = open_source(f"socketcand:127.0.0.1:{port[0]}/can0")
    store = CaptureStore()
    sess = CaptureSession(src, store, max_seconds=1.0).start()
    time.sleep(0.4)
    src.send(Frame(0, 0x7DF, b"\x02\x01\x0d"))
    sess.wait(3)
    assert [f.arbitration_id for f in store.frames] == [0x7E8, 0x18FEF100]
    assert store.protocols[0] == "OBD-II"
    assert any("< send 7DF 3 02 01 0D >" in r for r in received)


def test_socketcand_unreachable():
    with pytest.raises(SourceError, match="cannot reach"):
        open_source("socketcand:127.0.0.1:1/can0").open()


@pytest.mark.parametrize(
    "uri,err",
    [
        ("", "no source"),
        ("bogus:x", "unknown source"),
        ("sim:?level=9", "level"),
        ("sim:?attack=nuke", "attack"),
        ("sim:?seed=abc", "not a number"),
        ("pythoncan:", "interface"),
    ],
)
def test_uri_errors(uri, err):
    with pytest.raises(SourceError, match=err):
        open_source(uri)


def test_file_playback_timing_and_loop(tmp_path):
    p = tmp_path / "x.log"
    formats.save(p, [Frame(100 + i * 0.05, 0x100 + i, b"\x00") for i in range(10)])
    src = open_source(f"file:{p}?speed=2")
    store = CaptureStore()
    t0 = time.time()
    CaptureSession(src, store).start().wait(5)
    elapsed = time.time() - t0
    assert store.count == 10 and 0.18 < elapsed < 1.0  # 0.45 s recorded at 2x
    loop = open_source(f"file:{p}?speed=0&loop=1")
    store2 = CaptureStore()
    s2 = CaptureSession(loop, store2, max_frames=35).start()
    s2.wait(5)
    assert store2.count >= 35


def test_simulator_is_deterministic():
    a = VehicleSimulator(seed=5).generate(5.0)
    b = VehicleSimulator(seed=5).generate(5.0)
    assert [(f.arbitration_id, f.data, round(f.timestamp - a[0].timestamp, 9)) for f in a] == [
        (f.arbitration_id, f.data, round(f.timestamp - b[0].timestamp, 9)) for f in b
    ]
    assert VehicleSimulator(seed=6).generate(5.0) != a


def test_simulator_levels_move_ids():
    assert VehicleSimulator(seed=3, level=1).layout.door_id == 0x19B
    lay = VehicleSimulator(seed=3, level=3).layout
    assert lay.door_id != 0x19B or lay.door_byte != 2


def test_replay_onto_simulator_changes_vehicle_state():
    recorder = VehicleSimulator(seed=1, diagnostics=False, drive=False)
    recorder.open()
    recorder.control("doors", 0)
    unlock = [f for f in recorder.advance(0.5) if f.arbitration_id == recorder.layout.door_id][-1:]
    target = VehicleSimulator(seed=1, diagnostics=False, drive=False)
    target.open()
    assert target.state.doors_locked == 0b1111
    Replayer(unlock, target, speed=0).arm().run()
    assert target.state.doors_locked == 0


def test_replay_guards():
    sim = VehicleSimulator()
    sim.open()
    frames = [Frame(0, 0x123, b"\x01")]
    with pytest.raises(ReplayError, match="not armed"):
        Replayer(frames, sim).run()
    with pytest.raises(ReplayError, match="nothing to replay"):
        Replayer([Frame(0, 1, b"", error=True)], sim)

    class Physical(Source):
        kind, virtual, can_send = "hw", False, True

        def send(self, frame):
            pass

    with pytest.raises(ReplayError, match="physical"):
        Replayer(frames, Physical("hw:0"))
    assert Replayer(frames, Physical("hw:0"), confirm_physical=True).arm().run().sent == 1

    class ListenOnly(Source):
        kind, virtual, can_send = "lo", True, False

    with pytest.raises(ReplayError, match="cannot transmit"):
        Replayer(frames, ListenOnly("lo"))


def test_replay_rate_cap_and_stop():
    sent: list[float] = []

    class Sink(Source):
        kind, virtual, can_send = "sink", True, True

        def send(self, frame):
            sent.append(time.perf_counter())

    frames = [Frame(0, 1, b"") for _ in range(400)]
    r = Replayer(frames, Sink("s"), speed=0, max_rate=200).arm()
    r.start()
    time.sleep(0.5)
    r.stop()
    assert 60 <= len(sent) <= 130  # ~100 in 0.5 s at 200/s
    rep = Replayer(frames[:50], Sink("s"), speed=0, max_rate=100000).arm().run()
    assert rep.sent == 50
    with pytest.raises(ReplayError):
        rep_unarmed = Replayer(frames[:5], Sink("s"))
        rep_unarmed.arm().run()
        rep_unarmed.run()  # arming is single use


@needs_vcan
def test_socketcan_live_capture_and_replay_in_namespace():
    code = r"""
import time
from arbiter.core.capture import CaptureStore
from arbiter.core.session import CaptureSession
from arbiter.core.sources import open_source
from arbiter.core.replay import Replayer
from arbiter.core.frame import Frame
store = CaptureStore()
sess = CaptureSession("vcan0", store).start()
tx = open_source("socketcan:vcan0"); tx.open()
frames = [Frame(i * 0.001, 0x100 + i % 50, bytes([i & 0xFF] * (i % 9))) for i in range(1000)]
frames += [Frame(1.0, 0x18DAF110, b"\x02\x10\x03", extended=True), Frame(1.001, 0x123, bytes(range(48)), fd=True, brs=True), Frame(1.002, 0x321, b"", remote=True, dlc=3)]
r = Replayer(frames, tx, speed=0, max_rate=100000).arm().run()
time.sleep(0.3); sess.stop()
got = store.snapshot()
ok = [(f.arbitration_id, f.data, f.extended, f.fd, f.remote) for f in got] == [(f.arbitration_id, f.data, f.extended, f.fd, f.remote) for f in frames]
print("SENT", r.sent, "GOT", len(got), "MATCH", ok, "TX", sum(f.tx for f in got), "VIRTUAL", tx.virtual, "ERR", repr(sess.error))
"""
    r = run_in_netns(code)
    assert "SENT 1003 GOT 1003 MATCH True TX 1003 VIRTUAL True ERR ''" in r.stdout, r.stdout + r.stderr


@needs_vcan
def test_socketcan_interface_down_is_reported():
    code = r"""
import time, subprocess
from arbiter.core.capture import CaptureStore
from arbiter.core.session import CaptureSession
store = CaptureStore()
s = CaptureSession("vcan0", store).start()
subprocess.run(["ip", "link", "del", "vcan0"])
time.sleep(0.5)
print("RUNNING", s.running, "ERROR", s.error)
try:
    CaptureSession("nope0", store).start()
except Exception as e:
    print("BIND", type(e).__name__, e)
"""
    r = run_in_netns(code)
    assert "RUNNING False ERROR vcan0:" in r.stdout and "BIND SourceError cannot bind to nope0" in r.stdout, (
        r.stdout + r.stderr
    )


def test_replay_rate_holds_when_the_os_oversleeps(monkeypatch):
    """macOS and loaded CI machines wake late from sleep; the cap must still deliver the configured average rate."""
    import arbiter.core.replay as rp

    real_sleep = time.sleep
    monkeypatch.setattr(rp.time, "sleep", lambda s: real_sleep(s + 0.004 if s > 0 else 0))
    sent: list[float] = []

    class Sink(Source):
        kind, virtual, can_send = "sink", True, True

        def send(self, frame):
            sent.append(time.perf_counter())

    Replayer([Frame(0, 1, b"") for _ in range(100)], Sink("s"), speed=0, max_rate=200).arm().run()
    assert len(sent) == 100  # every frame is delivered despite the oversleeping timer
    # The cap is enforced on the average rate (pacing is anchored to the schedule), so the mean gap stays at/above 1/max_rate.
    mean_gap = (sent[-1] - sent[0]) / (len(sent) - 1)
    assert mean_gap >= 1 / 200 - 0.001
    # And the run stays bounded: oversleep slows it a little but rebasing keeps it from drifting without limit.
    assert sent[-1] - sent[0] <= 3.0
