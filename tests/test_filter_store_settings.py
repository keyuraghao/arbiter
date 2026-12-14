from __future__ import annotations

import json
import random
import threading

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arbiter.core.capture import CaptureFilter, CaptureStore
from arbiter.core.filter import FilterError, compile_filter, validate
from arbiter.core.frame import Frame, parse_compact
from arbiter.core.settings import BY_KEY, Settings, coerce, parse_decode_as

FRAMES = [
    "7DF#02010C",
    "7E8#04410C0B89",
    "7E0#021101",
    "7E8#037F1111",
    "123#DEADBEEF",
    "18FEF100#FF0001200000FFFF",
    "321#R2",
]


@pytest.fixture
def store():
    s = CaptureStore()
    s.extend(parse_compact(x, i, "can0") for i, x in enumerate(FRAMES))
    return s


@pytest.mark.parametrize(
    "flt,expected",
    [
        ("", [1, 2, 3, 4, 5, 6, 7]),
        ("can.id == 0x7e8", [2, 4]),
        ("can.id eq 0x7E8", [2, 4]),
        ("uds.nrc", [4]),
        ("uds.nrc == 0x11 && uds.rejected_sid == 0x11", [4]),
        ("obd.value > 700", [2]),
        ("obd.pid == 0x0c && !obd.reply", [1]),
        ("can.data[0] == 0x02", [1, 3]),
        ("can.data[-1] == 0xef", [5]),
        ("can.data[1:3] == ad:be", [5]),
        ("can.data[0] & 0xf0 == 0x00", [1, 2, 3, 4]),
        ("can.id in {0x100..0x1ff 0x7df}", [1, 5]),
        ("can.id not in {0x7df 0x7e8 0x7e0}", [5, 6, 7]),
        ('uds.service contains "reset"', [3, 4]),
        ('uds.nrc.name matches "^service"', [4]),
        ("can.data contains be:ef", [5]),
        ("can.data contains 0xad", [5]),
        ("can.extended", [6]),
        ("can.rtr", [7]),
        ("!isotp", [5, 6, 7]),
        ("can.id != 0x7e8", [1, 3, 5, 6, 7]),
        ("j1939.pgn == 65265 || can.dlc == 3", [1, 3, 6]),
        ("(can.id == 0x123 or can.id == 0x7df) and can.len > 3", [5]),
        ("frame.number >= 6", [6, 7]),
        ('can.dir == "rx"', [1, 2, 3, 4, 5, 6, 7]),
    ],
)
def test_filter_semantics(store, flt, expected):
    assert [i + 1 for i in store.select(flt)] == expected


@pytest.mark.parametrize(
    "bad",
    [
        "can.id ==",
        "foo.bar == 1",
        "__import__('os')",
        "can.id == (lambda: 1)()",
        "can.id.__class__",
        "1 == 1",
        "can.id == 1 == 2",
        "can.id in 5",
        "can.data[can.id] == 1",
        "can.id == open('x')",
        'uds.service matches "("',
        "can.id == [x for x in ()]",
        "can.id = 5",
        'can.id == "unterminated',
        "x" * 5000,
    ],
)
def test_hostile_and_broken_filters_are_rejected(bad):
    assert validate(bad) is not None


TOKENS = list('=!<>&|()[]{}:,.~-" ') + [
    "can.id",
    "can.data",
    "uds.nrc",
    "obd.value",
    "0x7e8",
    "12",
    "de:ad",
    "contains",
    "matches",
    "in",
    "not",
    " and ",
    " or ",
    "lambda",
    "__class__",
    "import",
    "..",
    "==",
    "&&",
    "||",
    '"x"',
    "isotp",
]


@settings(max_examples=2000, deadline=None)
@given(text=st.lists(st.sampled_from(TOKENS), max_size=25).map("".join))
def test_filter_compiler_only_ever_raises_filter_error(text):
    try:
        flt = compile_filter(text)
    except FilterError:
        return
    flt(lambda name: [1, b"\x01", "x"])  # evaluation never raises either


def test_capture_filter():
    cf = CaptureFilter("+7E0/7F0 -7E8")
    assert (
        cf(parse_compact("7E0#00"))
        and cf(parse_compact("7E5#00"))
        and not cf(parse_compact("7E8#00"))
        and not cf(parse_compact("123#00"))
    )
    assert CaptureFilter("-123")(parse_compact("124#00")) and not CaptureFilter("-123")(parse_compact("123#00"))
    with pytest.raises(ValueError):
        CaptureFilter("+zz")


def test_ring_buffer_trims_and_keeps_numbering():
    s = CaptureStore(max_frames=1000)
    s.extend(Frame(i * 0.001, 0x100 + i % 7, bytes([i & 0xFF])) for i in range(5000))
    assert s.count <= 1000 and len(s) == 5000
    assert s.frame(4999).data == bytes([4999 & 0xFF])
    with pytest.raises(IndexError):
        s.frame(s.base - 1 - s.base - 1)
    assert all(k >= s.base for k in s.engine.periods)


def test_live_filter_applies_to_new_frames():
    s = CaptureStore()
    s.set_filter("can.id == 0x7e8")
    s.extend([parse_compact("7E8#00", 0), parse_compact("123#00", 1), parse_compact("7E8#01", 2)])
    assert s.view == [0, 2]


def test_monotonic_timestamps():
    s = CaptureStore()
    s.extend([Frame(5, 1, b""), Frame(4, 1, b""), Frame(6, 1, b"")])
    assert [f.timestamp for f in s.frames] == [5, 5, 6]


def test_store_survives_dissector_exceptions(monkeypatch):
    s = CaptureStore()

    def boom(*a, **k):
        raise RuntimeError("bug")

    monkeypatch.setattr(s.engine, "dissect", boom)
    s.extend([parse_compact("7DF#02010D", 0)])  # diagnostic frames always take the full dissection path
    assert s.count == 1 and "dissector error" in s.infos[0]


def test_concurrent_ingest_filter_and_dissect():
    """A capture thread, a filtering thread and UI-like readers hammering one store at once."""
    s = CaptureStore(max_frames=5000)
    stop = threading.Event()
    errors: list[BaseException] = []

    def writer():
        rng = random.Random(1)
        t = 0.0
        while not stop.is_set():
            batch = []
            for _ in range(200):
                t += 0.0005
                cid = rng.choice([0x7DF, 0x7E8, 0x123, 0x244, 0x19B])
                batch.append(Frame(t, cid, bytes(rng.randrange(256) for _ in range(rng.randrange(9)))))
            s.extend(batch)

    def filterer():
        try:
            while not stop.is_set():
                s.set_filter(random.choice(["can.id == 0x123", "obd || uds", "", "can.len > 4"]))
        except BaseException as exc:
            errors.append(exc)

    def reader():
        try:
            while not stop.is_set():
                idx = s.indices()
                for i in idx[-50:]:
                    if i >= s.base:
                        try:
                            s.dissect(i)
                            s.summary(i)
                        except IndexError:
                            pass  # trimmed between listing and reading, which the GUI tolerates the same way
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=f) for f in (writer, filterer, reader, reader)]
    for t in threads:
        t.start()
    import time

    time.sleep(3)
    stop.set()
    for t in threads:
        t.join(10)
    assert not errors, errors
    assert len(s) > 5000 and s.count <= 5000  # trimming happened while readers and the filter were busy


def test_reconfigure_redissects():
    from arbiter.core.dissect.engine import DissectConfig

    s = CaptureStore()
    s.extend([parse_compact("705#05", 0)])
    assert s.protocols == ["CAN"]
    s.reconfigure(DissectConfig(canopen=True))
    assert s.protocols == ["CANopen"]


# ---------------------------------------------------------------- settings
def test_settings_coercion_and_validation():
    assert coerce(BY_KEY["capture.bitrate"], "250000") == 250000
    assert coerce(BY_KEY["display.colorize"], "off") is False
    assert coerce(BY_KEY["dissect.isotp_ids"], "7E0, 0x18DA10F1") == [0x7E0, 0x18DA10F1]
    for key, bad in (
        ("capture.bitrate", "fast"),
        ("capture.bitrate", 5),
        ("display.theme", "neon"),
        ("display.colorize", "maybe"),
        ("dissect.isotp_ids", "7E0,ZZ"),
        ("dissect.isotp_ids", "40000000"),
        ("analysis.injection_ratio", float("nan")),
        ("dissect.decode_as", "7E0=mystery"),
    ):
        with pytest.raises(ValueError):
            coerce(BY_KEY[key], bad)
    assert parse_decode_as("7E0=isotp, 0x123=canopen") == {0x7E0: "isotp", 0x123: "canopen"}


def test_settings_persist_notify_and_survive_corruption(tmp_path):
    path = tmp_path / "s.json"
    s = Settings.load(path)
    seen = []
    unsub = s.subscribe(lambda k, v: seen.append((k, v)))
    s.set("capture.bitrate", 125000)
    s.set("capture.bitrate", 125000)  # unchanged: no second notification
    unsub()
    s.set("display.theme", "paper")
    assert seen == [("capture.bitrate", 125000)]
    assert Settings.load(path).get("display.theme") == "paper"
    path.write_text(json.dumps({"capture.bitrate": "garbage", "unknown.key": 1, "display.font_size": 12}))
    s2 = Settings.load(path)
    assert s2.get("capture.bitrate") == 500000 and s2.get("display.font_size") == 12
    path.write_text("{{{ not json")
    assert Settings.load(path).get("capture.bitrate") == 500000
    with pytest.raises(KeyError):
        s2.get("nope")


def test_broken_listener_does_not_break_setter(tmp_path):
    s = Settings.load(tmp_path / "x.json")
    s.subscribe(lambda k, v: 1 / 0)
    assert s.set("display.font_size", 11) == 11


def test_stale_settings_file_never_undoes_a_newer_change(tmp_path, monkeypatch):
    """Windows can refuse a save while something holds the file open; a reload of that stale file must not revert."""
    import json

    from arbiter.core import settings as settings_mod

    path = tmp_path / "settings.json"
    s = settings_mod.Settings.load(path)
    s.set("display.theme", "paper")
    calls = []

    def locked(src, dst):
        calls.append(dst)
        raise PermissionError("in use")

    monkeypatch.setattr(settings_mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(settings_mod.os, "replace", locked)
    s.set("display.time_format", "absolute")  # the save fails: the file still says "relative"
    monkeypatch.undo()
    assert len(calls) == 20 and json.loads(path.read_text())["display.time_format"] == "relative"
    assert s.apply_external(json.loads(path.read_text())) == []
    assert s.get("display.time_format") == "absolute"
    # A real change by another process still applies, and only that key.
    raw = json.loads(path.read_text())
    raw["display.time_format"] = "delta"
    assert s.apply_external(raw) == ["display.time_format"] and s.get("display.theme") == "paper"


def test_settings_save_retries_a_briefly_locked_file(tmp_path, monkeypatch):
    import json

    from arbiter.core import settings as settings_mod

    s = settings_mod.Settings.load(tmp_path / "settings.json")
    real, fails = settings_mod.os.replace, [3]

    def flaky(src, dst):
        if fails[0]:
            fails[0] -= 1
            raise PermissionError("in use")
        real(src, dst)

    monkeypatch.setattr(settings_mod.time, "sleep", lambda _s: None)
    monkeypatch.setattr(settings_mod.os, "replace", flaky)
    s.set("display.time_format", "absolute")
    assert json.loads(s.path.read_text())["display.time_format"] == "absolute"
