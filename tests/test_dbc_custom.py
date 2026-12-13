from __future__ import annotations

import json
import random

import cantools
import pytest

from arbiter.core import dbc as dbcmod
from arbiter.core.capture import CaptureStore
from arbiter.core.dissect import custom
from arbiter.core.dissect.engine import DissectConfig
from arbiter.core.frame import Frame, parse_compact

SAMPLE = """VERSION ""

BU_: ECM BCM

BO_ 272 EngineData: 8 ECM
 SG_ EngineSpeed : 15|16@0+ (0.25,0) [0|16383.75] "rpm" BCM
 SG_ Coolant : 32|8@1+ (1,-40) [-40|215] "degC" BCM
 SG_ Gear : 40|4@1+ (1,0) [0|15] "" BCM

BO_ 2566844672 J1939Thing: 8 ECM
 SG_ Mux M : 0|8@1+ (1,0) [0|255] "" BCM
 SG_ A m1 : 8|16@1- (0.5,0) [0|0] "" BCM
 SG_ B m2 : 8|8@1+ (1,0) [0|0] "" BCM

CM_ BO_ 272 "Engine
data from the ECM";
CM_ SG_ 272 EngineSpeed "Crank speed";
VAL_ 272 Gear 0 "P" 1 "R" 2 "N" 3 "D" ;
BA_DEF_ BO_ "GenMsgCycleTime" INT 0 65535;
BA_ "GenMsgCycleTime" BO_ 272 10;
"""


def test_parse_sample_dbc():
    db = dbcmod.loads(SAMPLE)
    m = db.lookup(272, False)
    assert m.name == "EngineData" and m.cycle_ms == 10 and "ECM" in m.comment
    gear = next(s for s in m.signals if s.name == "Gear")
    assert gear.choices[3] == "D"
    data = bytes([0x00, 0x0B, 0x89, 0x00, 130, 3, 0, 0])
    vals = {s.name: v for s, v in m.decode(data)}
    assert vals["EngineSpeed"] == 0x0B89 * 0.25 and vals["Coolant"] == 90 and vals["Gear"] == 3
    ext = db.lookup(0x18FEF100 & 0x1FFFFFFF, True) or next(iter(x for x in db.messages.values() if x.extended))
    assert ext.multiplexer is not None
    assert {s.name for s, _ in ext.decode(bytes([1, 0x10, 0x00, 0, 0, 0, 0, 0]))} == {"Mux", "A"}
    assert {s.name for s, _ in ext.decode(bytes([2, 0x10, 0x00, 0, 0, 0, 0, 0]))} == {"Mux", "B"}


def test_dumps_loads_roundtrip():
    db = dbcmod.loads(SAMPLE)
    again = dbcmod.loads(dbcmod.dumps(db))
    for key, m in db.messages.items():
        m2 = again.messages[key]
        assert [
            (s.name, s.start, s.length, s.little_endian, s.signed, s.factor, s.offset, s.mux_value, s.multiplexer)
            for s in m.signals
        ] == [
            (s.name, s.start, s.length, s.little_endian, s.signed, s.factor, s.offset, s.mux_value, s.multiplexer)
            for s in m2.signals
        ]


def _random_signal(rng: random.Random):
    length = rng.randint(1, 32)
    little = rng.random() < 0.5
    if little:
        start = rng.randint(0, 64 - length)
    else:
        # Motorola: pick an MSB position such that the signal fits
        while True:
            start = rng.randint(0, 63)
            byte, bit = divmod(start, 8)
            msb_index = byte * 8 + (7 - bit)
            if msb_index + length <= 64:
                break
    return length, little, start


def test_signal_decoding_matches_cantools():
    """Thousands of random Intel/Motorola, signed/unsigned signals decoded by both engines must agree."""
    rng = random.Random(1234)
    for case in range(400):
        length, little, start = _random_signal(rng)
        signed = rng.random() < 0.3 and length > 1
        text = f'VERSION ""\nBU_: N\nBO_ 100 M: 8 N\n SG_ S : {start}|{length}@{1 if little else 0}{"-" if signed else "+"} (1,0) [0|0] "" N\n'
        ours = dbcmod.loads(text).lookup(100, False)
        theirs = cantools.database.load_string(text, "dbc").get_message_by_frame_id(100)
        for _ in range(10):
            data = bytes(rng.randrange(256) for _ in range(8))
            a = ours.decode(data)[0][1]
            b = theirs.decode(data, decode_choices=False, scaling=False)["S"]
            assert a == b, (case, start, length, little, signed, data.hex(), a, b)
        # encode -> decode round trip on our side
        value = rng.randrange(-(1 << (length - 1)) if signed else 0, (1 << (length - 1)) if signed else (1 << length))
        assert ours.decode(ours.encode({"S": value}))[0][1] == value


def test_dbc_drives_dissection_and_filters(tmp_path):
    p = tmp_path / "e.dbc"
    p.write_text(SAMPLE)
    store = CaptureStore(DissectConfig(dbc=dbcmod.load(p)))
    store.extend([Frame(i * 0.01, 272, bytes([0, 0x0B, 0x89 + i, 0, 130, 3, 0, 0])) for i in range(5)])
    assert store.protocols[0] == "DBC" and "EngineSpeed=738.25 rpm" in store.infos[0]
    assert len(store.select("dbc.EngineSpeed > 738.3")) == 4
    assert len(store.select('dbc.message == "EngineData"')) == 5


SPEC = {
    "name": "acme",
    "title": "ACME Body",
    "messages": [
        {
            "name": "Doors",
            "id": "0x19B",
            "mask": "0x7FF",
            "summary": "locks={locks} speed={speed}",
            "fields": [
                {"name": "locks", "start_bit": 16, "length": 4, "values": {"15": "all locked", "0": "all open"}},
                {"name": "speed", "start_byte": 3, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h"},
                {"name": "temp", "start_byte": 5, "length": 8, "signed": True, "offset": -10},
            ],
        }
    ],
}


def test_custom_protocol_dissects_and_filters(tmp_path):
    proto = custom.from_dict(SPEC)
    store = CaptureStore(DissectConfig(protocols=[proto]))
    store.extend(
        [parse_compact("19B#00008F1F40F6", 0), parse_compact("19B#000080000000", 1), parse_compact("123#00", 2)]
    )
    assert store.protocols[:2] == ["ACME", "ACME"] and store.protocols[2] == "CAN"
    assert "locks=all locked" in store.infos[0] and "speed=80" in store.infos[0]
    assert store.select("acme.locks == 0") == [1]
    assert store.select("acme.temp < -15") == [0]  # 0xF6 signed = -10, minus 10
    path = tmp_path / "acme.json"
    custom.save(proto, path)
    assert custom.load(path).to_dict() == proto.to_dict()


@pytest.mark.parametrize(
    "bad,msg",
    [
        ({}, "identifier"),
        ({"name": "can", "messages": [{"id": 1}]}, "reserved"),
        ({"name": "x", "messages": []}, "non-empty"),
        ({"name": "x", "messages": [{"id": "zz"}]}, "not an integer"),
        ({"name": "x", "messages": [{"id": 1, "fields": [{"name": "a", "length": 0}]}]}, "1-64 bits"),
        ({"name": "x", "messages": [{"id": 1, "fields": [{"name": "a"}, {"name": "a"}]}]}, "repeats"),
        ({"name": "x", "messages": [{"id": 1, "fields": [{"name": "a", "scale": "big"}]}]}, "numbers"),
        ({"name": "x", "messages": [{"id": 0x40000000}]}, "29-bit"),
    ],
)
def test_custom_protocol_validation(bad, msg):
    with pytest.raises(custom.ProtocolError, match=msg):
        custom.from_dict(bad)


def test_custom_protocol_keyword_names_are_rejected():
    with pytest.raises(custom.ProtocolError):
        custom.from_dict({"name": "class", "messages": [{"id": 1}]})


def test_custom_protocol_short_frames_do_not_match():
    proto = custom.from_dict(SPEC)
    assert proto.dissect(parse_compact("19B#0000", 0)) is None


def test_custom_protocol_json_errors(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{nope")
    with pytest.raises(custom.ProtocolError, match="invalid JSON"):
        custom.load(p)
    assert json.dumps(custom.from_dict(SPEC).to_dict())
