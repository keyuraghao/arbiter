"""pcap and pcapng with LINKTYPE_CAN_SOCKETCAN (227), so captures move both ways between Arbiter and Wireshark."""

from __future__ import annotations

import struct
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..frame import CAN_EFF_MASK, Frame

LINKTYPE_CAN_SOCKETCAN = 227
# Snapshot length written by Arbiter's pcap writer. Readers ignore it; we use it to know the file is in network order.
ARBITER_SNAPLEN = 65536 + 72
CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
CANFD_BRS = 0x01
CANFD_ESI = 0x02
CANFD_FDF = 0x04


def encode(frame: Frame) -> bytes:
    can_id = frame.arbitration_id & (CAN_EFF_MASK if frame.extended else 0x7FF)
    if frame.extended:
        can_id |= CAN_EFF_FLAG
    if frame.remote:
        can_id |= CAN_RTR_FLAG
    if frame.error:
        can_id = CAN_ERR_FLAG | (frame.arbitration_id & CAN_EFF_MASK)
    flags = 0
    if frame.fd:
        flags = CANFD_FDF | (CANFD_BRS if frame.brs else 0) | (CANFD_ESI if frame.esi else 0)
    length = frame.dlc if frame.remote else len(frame.data)
    # The pseudo-header's id is big-endian; Wireshark also accepts host order but network order is the spec.
    return struct.pack(">IBBBB", can_id, length, flags, 0, 0) + frame.data


def decode(buf: bytes, timestamp: float, channel: str = "", big_endian_id: bool = True) -> Frame | None:
    if len(buf) < 8:
        return None
    (raw_id,) = struct.unpack(">I" if big_endian_id else "<I", buf[:4])
    length, flags = buf[4], buf[5]
    data = buf[8 : 8 + length]
    fd = bool(flags & CANFD_FDF) or length > 8
    if raw_id & CAN_ERR_FLAG:
        return Frame(timestamp, raw_id & CAN_EFF_MASK, data, error=True, channel=channel)
    extended = bool(raw_id & CAN_EFF_FLAG)
    remote = bool(raw_id & CAN_RTR_FLAG)
    can_id = raw_id & (CAN_EFF_MASK if extended else 0x7FF)
    if remote:
        return Frame(timestamp, can_id, b"", extended=extended, remote=True, dlc=length, channel=channel)
    return Frame(
        timestamp,
        can_id,
        bytes(data),
        extended=extended,
        fd=fd,
        brs=bool(flags & CANFD_BRS),
        esi=bool(flags & CANFD_ESI),
        channel=channel,
    )


def _score(raw: int) -> int:
    """How plausible one 32-bit id word is: a clean 11-bit id scores 2, a 29-bit id scores 1, junk scores 0."""
    if raw & CAN_ERR_FLAG:
        # real error frames carry only the class bits defined in linux/can/error.h (below 0x400)
        return 1 if not raw & (CAN_EFF_FLAG | CAN_RTR_FLAG) and (raw & 0x1FFFFFFF) < 0x400 else 0
    if raw & CAN_EFF_FLAG:
        # a little-endian 11-bit id read big-endian looks extended with the low 16 bits zero, which real 29-bit ids almost never are
        return 1 if raw & 0xFFFF else 0
    return 2 if (raw & ~CAN_RTR_FLAG) <= 0x7FF else 0


def _big_endian_ids(bufs: list[bytes]) -> bool:
    """Decide the id byte order for a file or interface. The spec says network order (big-endian), so that is the default;
    host order is chosen only when the evidence is strong, because an extended id 0 and a little-endian standard id 0x080 are
    byte-for-byte identical."""
    sample = [b[:4] for b in bufs[:500] if len(b) >= 4]
    if not sample:
        return True
    be_ok = sum(1 for b in sample if _score(struct.unpack(">I", b)[0]))
    le_vals = [struct.unpack("<I", b)[0] for b in sample]
    le_ok = sum(1 for v in le_vals if _score(v))
    le_ids = {v & 0x1FFFFFFF for v in le_vals}
    n = len(sample)
    return not (le_ok >= 0.9 * n and be_ok <= 0.1 * n and len(le_ids) >= 2)


def read(path: str | Path) -> Iterator[Frame]:
    raw = Path(path).read_bytes()
    try:
        packets = (
            _read_pcapng(raw) if raw[:4] == b"\x0a\x0d\x0d\x0a" else [(t, n, b, "") for t, n, b in _read_pcap(raw)]
        )
    except (struct.error, IndexError) as exc:
        raise ValueError(f"truncated or corrupt capture: {exc}") from exc
    by_iface: dict[str, list[bytes]] = {}
    for _ts, name, buf, _c in packets:
        by_iface.setdefault(name, []).append(buf)
    # our writers always use network order: pcapng tags the section header, pcap uses a distinctive snapshot length
    ours = b"Arbiter " in raw[:256] or (
        len(raw) >= 20 and raw[:4] == b"\xd4\xc3\xb2\xa1" and struct.unpack("<I", raw[16:20])[0] == ARBITER_SNAPLEN
    )
    order = {name: True if ours else _big_endian_ids(bufs) for name, bufs in by_iface.items()}
    for ts, name, buf, comment in packets:
        frame = decode(buf, ts, name, order[name])
        if frame is None:
            continue
        if comment:
            _apply_comment(frame, comment)
        yield frame


def _apply_comment(frame: Frame, comment: str) -> None:
    """Restore what write_pcapng stores in packet comments: direction, dataset label and a free-text note."""
    rest: list[str] = []
    for word in comment.split(" "):
        if word == "tx" and not rest:
            frame.tx = True
        elif word.startswith("label=") and not rest:
            frame.label = word[6:]
        else:
            rest.append(word)
    if rest:
        frame.set_note(" ".join(rest))


def _read_pcap(raw: bytes) -> list[tuple[float, str, bytes]]:
    if len(raw) < 24:
        raise ValueError("file is shorter than a pcap header")
    magic = raw[:4]
    if magic not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
        raise ValueError("not a pcap file")
    endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", raw[20:24])[0] & 0x0FFFFFFF
    if linktype != LINKTYPE_CAN_SOCKETCAN:
        raise ValueError(f"pcap link type {linktype} is not SocketCAN (227)")
    out = []
    pos = 24
    while pos + 16 <= len(raw):
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", raw[pos : pos + 16])
        pos += 16
        if incl > 262144:
            raise ValueError("packet length is implausible (corrupt file)")
        out.append((sec + frac / (1e9 if nano else 1e6), "can0", raw[pos : pos + incl]))
        pos += incl
    return out


def _read_pcapng(raw: bytes) -> list[tuple[float, str, bytes, str]]:
    pos = 0
    endian = "<"
    interfaces: list[tuple[int, float, str]] = []
    out = []
    while pos + 12 <= len(raw):
        if raw[pos : pos + 4] == b"\x0a\x0d\x0d\x0a":
            bom = raw[pos + 8 : pos + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            btype = 0x0A0D0D0A
            interfaces = []
        else:
            btype = struct.unpack(endian + "I", raw[pos : pos + 4])[0]
        blen = struct.unpack(endian + "I", raw[pos + 4 : pos + 8])[0]
        if blen < 12 or blen % 4 or pos + blen > len(raw):
            break
        body = raw[pos + 8 : pos + blen - 4]
        if btype == 1 and len(body) >= 8:  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[:2])[0]
            resolution, name = 1e-6, f"if{len(interfaces)}"
            opos = 8
            while opos + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[opos : opos + 4])
                value = body[opos + 4 : opos + 4 + olen]
                if code == 0:
                    break
                if code == 2:
                    name = value.decode("utf-8", "replace")
                if code == 9 and value:
                    r = value[0]
                    resolution = 2.0 ** -(r & 0x7F) if r & 0x80 else 10.0 ** -min(r, 30)
                opos += 4 + ((olen + 3) & ~3)
            interfaces.append((linktype, resolution, name))
        elif btype == 6 and len(body) >= 20:  # Enhanced Packet Block
            iface, hi, lo, caplen, _ = struct.unpack(endian + "IIIII", body[:20])
            linktype, resolution, name = interfaces[iface] if iface < len(interfaces) else (227, 1e-6, "can0")
            if linktype == LINKTYPE_CAN_SOCKETCAN:
                comment = ""
                opos = 20 + ((caplen + 3) & ~3)
                while opos + 4 <= len(body):
                    code, olen = struct.unpack(endian + "HH", body[opos : opos + 4])
                    if code == 0:
                        break
                    if code == 1:
                        comment = body[opos + 4 : opos + 4 + olen].decode("utf-8", "replace")
                    opos += 4 + ((olen + 3) & ~3)
                out.append((((hi << 32) | lo) * resolution, name, body[20 : 20 + caplen], comment))
        elif btype == 3 and interfaces and len(body) >= 4:  # Simple Packet Block
            out.append((0.0, interfaces[0][2], body[4:], ""))
        pos += blen
    return out


def write_pcap(path: str | Path, frames: Iterable[Frame]) -> int:
    count = 0
    with Path(path).open("wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, ARBITER_SNAPLEN, LINKTYPE_CAN_SOCKETCAN))
        for f in frames:
            pkt = encode(f)
            sec = int(f.timestamp)
            usec = int(round((f.timestamp - sec) * 1e6))
            if usec >= 1_000_000:
                sec, usec = sec + 1, usec - 1_000_000
            fh.write(struct.pack("<IIII", sec, usec, len(pkt), len(pkt)) + pkt)
            count += 1
    return count


def _option(code: int, value: bytes) -> bytes:
    pad = (4 - len(value) % 4) % 4
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * pad


def _block(btype: int, body: bytes) -> bytes:
    body += b"\x00" * ((4 - len(body) % 4) % 4)
    total = len(body) + 12
    return struct.pack("<II", btype, total) + body + struct.pack("<I", total)


def write_pcapng(path: str | Path, frames: Iterable[Frame]) -> int:
    """Write pcapng with one interface per channel and a comment on frames that carry a label or were transmitted."""
    from arbiter import __version__

    out = bytearray()
    shb_opts = _option(4, f"Arbiter {__version__}".encode()) + _option(0, b"")
    out += _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1) + shb_opts)
    ifaces: dict[str, int] = {}
    count = 0
    for f in frames:
        name = f.channel or "can0"
        if name not in ifaces:
            ifaces[name] = len(ifaces)
            opts = _option(2, name.encode()) + _option(9, b"\x06") + _option(0, b"")
            out += _block(1, struct.pack("<HHI", LINKTYPE_CAN_SOCKETCAN, 0, 0) + opts)
        pkt = encode(f)
        ticks = int(round(f.timestamp * 1e6))
        padded = pkt + b"\x00" * ((4 - len(pkt) % 4) % 4)
        comments = []
        if f.tx:
            comments.append("tx")
        if f.label:
            comments.append(f"label={f.label}")
        if f.meta:
            note = f.note()
            if note:
                comments.append(note)
        opts = (_option(1, " ".join(comments).encode()) + _option(0, b"")) if comments else b""
        out += _block(
            6, struct.pack("<IIIII", ifaces[name], ticks >> 32, ticks & 0xFFFFFFFF, len(pkt), len(pkt)) + padded + opts
        )
        count += 1
    Path(path).write_bytes(bytes(out))
    return count
