from __future__ import annotations

import shutil
import subprocess

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from arbiter.core import formats
from arbiter.core.formats import candump, csvfmt, pcap
from arbiter.core.frame import FD_LENGTHS, Frame, dlc_to_len, len_to_dlc, parse_compact

frames_st = st.builds(
    lambda ts, ext, cid, kind, data, ch, tx: _mk(ts, ext, cid, kind, data, ch, tx),
    st.floats(min_value=0, max_value=2e9, allow_nan=False).map(lambda x: round(x, 6)),
    st.booleans(),
    st.integers(min_value=0, max_value=0x1FFFFFFF),
    st.sampled_from(["data", "fd", "rtr"]),
    st.binary(min_size=0, max_size=64),
    st.sampled_from(["can0", "vcan1", "slcan0"]),
    st.booleans(),
)


def _mk(ts, ext, cid, kind, data, ch, tx):
    cid = cid if ext else cid & 0x7FF
    if kind == "fd":
        data = data[: FD_LENGTHS[len_to_dlc(len(data))]]
        data = data.ljust(FD_LENGTHS[len_to_dlc(len(data))], b"\x00")
        return Frame(ts, cid, data, extended=ext, fd=True, brs=bool(cid & 1), channel=ch, tx=tx)
    if kind == "rtr":
        return Frame(ts, cid, b"", extended=ext, remote=True, dlc=len(data) % 9, channel=ch, tx=tx)
    return Frame(ts, cid, data[:8], extended=ext, channel=ch, tx=tx)


def same(a: Frame, b: Frame) -> bool:
    return (a.arbitration_id, a.extended, a.remote, a.fd, bytes(a.data)) == (
        b.arbitration_id,
        b.extended,
        b.remote,
        b.fd,
        bytes(b.data),
    )


def test_parse_compact_examples():
    f = parse_compact("7df#02010d")
    assert (f.arbitration_id, f.data, f.extended) == (0x7DF, b"\x02\x01\x0d", False)
    assert parse_compact("1F334455#11").extended
    r = parse_compact("123#R4")
    assert r.remote and r.dlc == 4
    fd = parse_compact("123##3" + "AA" * 12)
    assert fd.fd and fd.brs and fd.esi and len(fd.data) == 12
    e = parse_compact("20000080#0000000000000000")
    assert e.error and e.arbitration_id == 0x80


@pytest.mark.parametrize(
    "bad", ["", "123", "#11", "123#XYZ", "123#" + "00" * 9, "123456789#00", "123##", "123##1" + "00" * 65]
)
def test_parse_compact_rejects(bad):
    with pytest.raises(ValueError):
        parse_compact(bad)


def test_dlc_tables():
    for n in range(65):
        dlc = len_to_dlc(n)
        assert FD_LENGTHS[dlc] >= n and (dlc == 0 or FD_LENGTHS[dlc - 1] < n)
    assert dlc_to_len(15, True) == 64 and dlc_to_len(15, False) == 8
    with pytest.raises(ValueError):
        len_to_dlc(65)


@pytest.mark.parametrize("ext", [".pcapng", ".pcap", ".log", ".asc", ".csv"])
@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(frames=st.lists(frames_st, min_size=1, max_size=40))
def test_roundtrip_every_format(tmp_path, ext, frames):
    frames.sort(key=lambda f: f.timestamp)
    path = tmp_path / f"x{ext}"
    assert formats.save(path, frames) == len(frames)
    back = list(formats.load(path))
    assert len(back) == len(frames)
    for a, b in zip(frames, back, strict=True):
        assert same(a, b), (a, b)
        if ext in (".pcapng", ".log", ".csv"):
            assert a.tx == b.tx


@settings(max_examples=300, deadline=None)
@given(blob=st.binary(max_size=2000))
def test_readers_never_crash_on_garbage(tmp_path_factory, blob):
    """Malformed files may yield nothing or raise ValueError/OSError, never anything else."""
    d = tmp_path_factory.mktemp("garbage")
    for name in ("g.pcapng", "g.pcap", "g.log", "g.asc", "g.csv", "g.bin"):
        p = d / name
        p.write_bytes(blob)
        try:
            list(formats.load(p))
        except (ValueError, OSError, UnicodeDecodeError):
            pass


@settings(max_examples=200, deadline=None)
@given(text=st.text(max_size=300))
def test_candump_lines_never_crash(text):
    try:
        list(candump.parse_lines(text.splitlines()))
    except ValueError:
        pass


def test_pcap_header_variants(tmp_path):
    f = Frame(1.25, 0x123, b"\x01\x02", channel="can0")
    pkt = pcap.encode(f)
    import struct

    for magic, endian, nano in ((0xA1B2C3D4, "<", False), (0xA1B2C3D4, ">", False), (0xA1B23C4D, "<", True)):
        body = struct.pack(endian + "IHHiIII", magic, 2, 4, 0, 0, 72, 227)
        frac = 250000000 if nano else 250000
        body += struct.pack(endian + "IIII", 1, frac, len(pkt), len(pkt)) + pkt
        p = tmp_path / "v.pcap"
        p.write_bytes(body)
        (g,) = list(formats.load(p))
        assert g.arbitration_id == 0x123 and g.data == b"\x01\x02" and abs(g.timestamp - 1.25) < 1e-6


def test_pcap_little_endian_ids_from_older_tools(tmp_path):
    import struct

    body = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 72, 227)
    for cid in (0x7E8, 0x7DF, 0x123, 0x244, 0x19B):
        pkt = struct.pack("<IBBBB", cid, 4, 0, 0, 0) + b"\x03\x41\x0d\x00"
        body += struct.pack("<IIII", 0, 0, len(pkt), len(pkt)) + pkt
    p = tmp_path / "le.pcap"
    p.write_bytes(body)
    assert [f.arbitration_id for f in formats.load(p)] == [0x7E8, 0x7DF, 0x123, 0x244, 0x19B]
    assert not any(f.extended for f in formats.load(p))


def test_pcap_rejects_other_link_types(tmp_path):
    import struct

    p = tmp_path / "eth.pcap"
    p.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    with pytest.raises(ValueError, match="227"):
        list(formats.load(p))


def test_human_candump_listing_from_the_book(tmp_path):
    p = tmp_path / "book.txt"
    p.write_text(
        "  slcan0  388   [2]  01 10\n  slcan0  7DF   [3]  02 09 02\n  slcan0  7E8   [8]  10 14 49 02 01 31 47 31\n"
    )
    fr = list(formats.load(p))
    assert [f.arbitration_id for f in fr] == [0x388, 0x7DF, 0x7E8]
    assert fr[2].data[0] == 0x10


def test_kayak_log_with_metadata(tmp_path):
    p = tmp_path / "kayak.log"
    p.write_text(
        'PLATFORM NO_PLATFORM\nDESCRIPTION "No description"\nDEVICE_ALIAS OBD Port slcan0\n(1094.141850) slcan0 128#a20001\n(1094.141863) slcan0 380#02020000e0007e0e\n'
    )
    fr = list(formats.load(p))
    assert len(fr) == 2 and fr[0].timestamp == pytest.approx(1094.14185)


def test_vector_asc_line_from_can_utils(tmp_path):
    p = tmp_path / "a.asc"
    p.write_text(
        "date Mon Jan 1 00:00:00 2024\nbase hex  timestamps absolute\n0.002367 1 390x Rx d 8 17 00 14 00 C0 00 08 00\n"
    )
    (f,) = list(formats.load(p))
    assert f.extended and f.arbitration_id == 0x390 and f.data == bytes.fromhex("17001400C0000800")


def test_hcrl_datasets(tmp_path):
    a = tmp_path / "hcrl.csv"
    a.write_text(
        "1478198376.389427,0316,8,05,21,68,09,21,21,00,6f,R\n1478198376.389636,018f,8,fe,5b,00,00,00,3c,00,00,T\n"
    )
    fr = list(formats.load(a))
    assert [f.label for f in fr] == ["R", "T"] and fr[1].arbitration_id == 0x18F
    b = tmp_path / "attack_free.txt"
    b.write_text("Timestamp: 1479121434.850202        ID: 0350    000    DLC: 8    05 28 84 66 6d 00 00 a2\n")
    (f,) = list(formats.load(b))
    assert f.arbitration_id == 0x350 and f.data[-1] == 0xA2


def test_savvycan_gvret_csv(tmp_path):
    p = tmp_path / "gvret.csv"
    p.write_text(
        "Time Stamp,ID,Extended,Dir,Bus,LEN,D1,D2,D3,D4,D5,D6,D7,D8\n1000000,00000110,false,Rx,0,8,00,0B,89,35,00,38,00,00\n"
    )
    (f,) = list(formats.load(p))
    assert f.arbitration_id == 0x110 and f.data[1:3] == b"\x0b\x89" and f.timestamp == 1.0


def test_save_rejects_unknown_extension(tmp_path):
    with pytest.raises(ValueError):
        formats.save(tmp_path / "x.xyz", [Frame(0, 1, b"")])


@pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")
def test_wireshark_reads_our_pcapng(tmp_path):
    fr = [
        parse_compact("7DF#02010D", 1.0, "can0"),
        parse_compact("18DAF110#0322F190", 1.1, "can0"),
        parse_compact("123##1" + "11" * 12, 1.2, "can1"),
    ]
    fr[0].meta["note"] = "speed request"
    p = tmp_path / "w.pcapng"
    formats.save(p, fr)
    out = subprocess.run(
        ["tshark", "-r", str(p), "-T", "fields", "-e", "can.id", "-e", "can.flags.xtd", "-e", "frame.comment"],
        capture_output=True,
        text=True,
        timeout=60,
    )
    rows = [r.split("\t") for r in out.stdout.strip().splitlines()]
    assert [int(r[0]) for r in rows] == [0x7DF, 0x18DAF110, 0x123]
    assert rows[1][1] in ("True", "1") and "speed request" in rows[0][2]


def test_csv_header_roundtrip_keeps_labels(tmp_path):
    fr = [Frame(1, 0x10, b"\x01", label="T"), Frame(2, 0x11, b"\x02", label="R")]
    p = tmp_path / "l.csv"
    csvfmt.write(p, fr)
    assert [f.label for f in formats.load(p)] == ["T", "R"]


def test_pcapng_keeps_labels_direction_and_notes(tmp_path):
    fr = [Frame(1, 0x244, b"\x01", label="T", tx=True), Frame(2, 0x110, b"\x02")]
    fr[1].meta["note"] = "rpm lives here"
    p = tmp_path / "n.pcapng"
    formats.save(p, fr)
    back = list(formats.load(p))
    assert (
        (back[0].label, back[0].tx) == ("T", True) and back[1].meta.get("note") == "rpm lives here" and not back[1].tx
    )


def test_csv_parser_errors_become_value_errors(tmp_path, monkeypatch):
    import csv

    p = tmp_path / "x.csv"
    p.write_text("a,b,c,d\n1,2,3,4\n")

    def broken(*a, **k):
        raise csv.Error("line contains NUL")

    monkeypatch.setattr(csvfmt.csv, "reader", broken)
    with pytest.raises(ValueError, match="malformed CSV"):
        list(formats.load(p))
