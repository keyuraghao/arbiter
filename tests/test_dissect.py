from __future__ import annotations

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from arbiter.core.dissect import Engine, canopen, isotp, j1939, obd, uds
from arbiter.core.dissect.engine import DissectConfig
from arbiter.core.dissect.tables import DTC_LETTERS, decode_dtc, decode_vin, encode_dtc, vin_check_digit
from arbiter.core.frame import Frame, parse_compact


def run(lines, cfg=None):
    e = Engine(cfg)
    out = []
    for i, s in enumerate(lines):
        f = parse_compact(s, i * 0.001, "can0")
        e.feed(i, f)
        out.append(e.dissect(i, f))
    return e, out


def test_book_vin_query_reassembles():
    _, d = run(
        [
            "7DF#0209020000000000",
            "7E8#1014490201314731",
            "7E0#3000000000000000",
            "7E8#215A543533383236",
            "7E8#2246313039313439",
        ]
    )
    last = d[-1]
    assert last.protocol == "OBD-II"
    assert last.fields()["obd.vin"] == ["1G1ZT53826F109149"]
    assert last.reassembled == b"I\x02\x011G1ZT53826F109149"
    assert last.fields()["isotp.frames"] == ["2,4,5"]


def test_book_examples_single_frames():
    _, d = run(["7DF#02010d", "7E8#03410d00", "7DF#021101", "7E8#037F1111", "7E8#0643020068C10700"])
    assert d[1].fields()["obd.value"] == [0.0]
    assert d[3].fields()["uds.nrc"] == [0x11] and d[3].fields()["uds.nrc.name"] == ["serviceNotSupported"]
    assert d[4].fields()["obd.dtc"] == ["P0068", "U0107"]


def test_rpm_formula_from_chapter_7():
    _, d = run(["7E8#04410C0B89"])
    assert d[0].fields()["obd.value"] == [0x0B89 / 4]


def test_isotp_long_message_sequence_wraps_past_15():
    payload = bytes(range(200))
    frames = [f"7E8#1{len(payload) >> 8:X}{len(payload) & 0xFF:02X}" + payload[:6].hex()]
    rest = payload[6:]
    for k in range((len(rest) + 6) // 7):
        frames.append(f"7E8#2{(k + 1) & 0xF:X}" + rest[7 * k : 7 * k + 7].hex())
    e, d = run(frames)
    assert d[-1].reassembled == payload
    assert not any(x.fields().get("isotp.error") for x in d)


def test_isotp_sequence_error_reported():
    _, d = run(["7E8#1014490201314731", "7E8#225A543533383236"])
    assert "expected SN 1" in d[1].fields()["isotp.error"][0]


def test_isotp_cf_without_ff():
    _, d = run(["7E8#215A543533383236"])
    assert d[0].fields()["isotp.error"] == ["consecutive frame without first frame"]


def test_isotp_fd_single_frame_and_32bit_first_frame():
    _, d = run(["7E8##1" + "000A" + "22F190" + "11" * 7 + "CC" * 3])
    assert d[0].fields()["isotp.len"] == [10]
    e = Engine()
    big = 5000
    f = parse_compact("7E8#1000" + big.to_bytes(4, "big").hex() + "6201", 0, "c")
    e.feed(0, f)
    assert e.events[0].total == big


def test_isotp_extended_addressing():
    cfg = DissectConfig(extended_addressing={0x6F1}, isotp_ids={0x6F1})
    _, d = run(["6F1#12031902FF"], cfg)
    assert d[0].fields()["isotp.ext_addr"] == [0x12] and d[0].protocol == "UDS"


def test_isotp_flow_control_fields():
    _, d = run(["7E0#300A14"])
    f = d[0].fields()
    assert f["isotp.fc.status"] == ["ContinueToSend"] and f["isotp.fc.bs"] == [10] and f["isotp.fc.stmin"] == [0x14]
    assert isotp.stmin_seconds(0xF3) == pytest.approx(0.0003)


def test_isotp_learns_unknown_pair_only_from_full_handshake():
    e, d = run(["644#1014620102030405", "244#3000000000000000", "644#2106070809101112", "644#22131415161718AA"])
    assert e.isotp.learned == {0x644: 0x244, 0x244: 0x644}
    assert d[-1].protocol == "UDS"
    # FF-like counter followed by an FC-like byte elsewhere, but no CF: never learned
    e2, _ = run(["2C4#1010080011223344", "300#3000000000000000", "2C4#1111080011223344"])
    assert e2.isotp.learned == {}


@settings(max_examples=500, deadline=None)
@given(payload=st.binary(min_size=1, max_size=4095))
def test_uds_and_obd_dissectors_never_crash(payload):
    for mod in (uds, obd):
        try:
            item, info = mod.dissect(payload, 0, "reassembled")
        except (IndexError, ValueError):
            raise AssertionError(f"{mod.__name__} crashed on {payload[:16].hex()}") from None
        assert isinstance(info, str)
        for it in item.walk():
            assert it.offset < 0 or it.offset + it.length <= len(payload) + 1


@settings(max_examples=800, deadline=None)
@given(
    frames=st.lists(
        st.tuples(
            st.sampled_from([0x7DF, 0x7E0, 0x7E8, 0x737, 0x73F, 0x123, 0x18DAF110]), st.binary(min_size=0, max_size=8)
        ),
        max_size=40,
    )
)
def test_engine_never_crashes_on_random_traffic(frames):
    e = Engine(DissectConfig(canopen=True))
    for i, (cid, data) in enumerate(frames):
        f = Frame(i * 0.001, cid, data, extended=cid > 0x7FF)
        proto, info = e.feed(i, f)
        d = e.dissect(i, f)
        assert d.protocol and isinstance(info, str)
        d.fields()


def test_uds_services_decode():
    cases = {
        "1003": ("uds.session", 3),
        "5003003201F4": ("uds.session", 3),
        "2701": ("uds.sa.level", 1),
        "6701AABBCCDD": ("uds.sa.seed", bytes.fromhex("AABBCCDD")),
        "2702DEADBEEF": ("uds.sa.key", bytes.fromhex("DEADBEEF")),
        "22F190": ("uds.did", 0xF190),
        "3101FF00": ("uds.routine", 0xFF00),
        "23440000100000000100": ("uds.memory.address", 0x00001000),
        "3601AABB": ("uds.block_counter", 1),
        "7F2735": ("uds.nrc", 0x35),
        "3E80": ("uds.suppress_reply", True),
        "8502": ("uds.control", "off"),
        "2803": ("uds.control", "disableRxAndTx"),
    }
    for hexs, (field, value) in cases.items():
        item, _ = uds.dissect(bytes.fromhex(hexs), 0, "reassembled")
        fields: dict = {}
        for it in item.walk():
            fields.setdefault(it.abbrev, []).append(True if it.value is None else it.value)
        assert value in fields.get(field, []), (hexs, field, fields.get(field))


def test_uds_read_dtc_information():
    item, info = uds.dissect(bytes.fromhex("5902FF0068000F C107002F".replace(" ", "")), 0, "r")
    assert "2 DTC(s)" in info and "P0068-00" in info


def test_obd_supported_pids_bitmap():
    item, info = obd.dissect(bytes.fromhex("4100BE1FA813"), 0, "f")
    assert "01 03 04 05 06 07" in info.replace("PIDs supported [01-20] = ", "")


@pytest.mark.parametrize("letter", list(DTC_LETTERS))
def test_dtc_roundtrip_all_codes(letter):
    for d2 in range(4):
        for rest in (0x000, 0x068, 0x5A7, 0xFFF):
            code = f"{letter}{d2}{rest:03X}"
            raw = encode_dtc(code)
            assert decode_dtc(raw[0], raw[1]) == code


def test_vin_decoding_and_check_digit():
    v = decode_vin("1G1ZT53826F109149")
    assert v["manufacturer"].startswith("Chevrolet") and v["model_year"] == "2006" and v["check_digit_valid"] == "True"
    assert vin_check_digit("11111111111111111") == "1"
    assert decode_vin("1G1ZT53826F10914")["check_digit_valid"] == "n/a"
    assert decode_vin("5YJ3E1EA7KF123456")["model_year"] == "2019"


def test_j1939_split_and_decode():
    p = j1939.split_id(0x0CF00400)
    assert p == {"priority": 3, "pgn": 61444, "pf": 0xF0, "ps": 0x04, "sa": 0x00, "da": 0xFF}
    p = j1939.split_id(0x18EA0021)
    assert p["pgn"] == 59904 and p["da"] == 0x00 and p["sa"] == 0x21
    item, info = j1939.dissect(Frame(0, 0x0CF00400, bytes([0xF0, 0x7D, 0x7D, 0xA0, 0x0F, 0xFF, 0xFF, 0xFF])))
    assert "EEC1" in info and "Engine speed=500rpm" in info


def test_canopen_functions():
    assert canopen.function_of(0x000) == "NMT"
    assert canopen.function_of(0x080) == "SYNC"
    assert canopen.function_of(0x081) == "EMCY"
    assert canopen.function_of(0x701) == "Heartbeat"
    assert canopen.function_of(0x601) == "SDO rx"
    _, info = canopen.dissect(Frame(0, 0x000, b"\x01\x05"))
    assert "Start remote node -> node 5" in info
    _, info = canopen.dissect(Frame(0, 0x705, b"\x05"))
    assert "Operational" in info
    _, info = canopen.dissect(Frame(0, 0x605, bytes.fromhex("4018100100000000")))
    assert "0x1018:1" in info


def test_error_frame_classes():
    _, d = run(["20000044#0004000000000000"])
    f = d[0].fields()
    assert "bus off" in f["can.err.class"] and "Controller: RX warning level" not in f["can.err.class"]
    assert d[0].protocol == "CAN ERR"


def test_decode_as_overrides():
    cfg = DissectConfig(decode_as={0x7E8: "raw", 0x705: "canopen"})
    _, d = run(["7E8#03410d00", "705#05"], cfg)
    assert d[0].protocol == "CAN" and d[1].protocol == "CANopen"
