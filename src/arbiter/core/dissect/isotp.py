"""ISO 15765-2 (ISO-TP) reassembly and dissection.

The reassembler is stateful and is fed frames in capture order. Diagnostic id ranges (0x7DF, 0x7E0-0x7EF, 29-bit 0x18DA/0x18DB) are treated as ISO-TP up front; any other id pair is learned when a First Frame on one id is answered by a Flow Control on another within 250 ms, which is how unknown OEM diagnostic channels (the book's 0x244/0x644 example) surface without configuration.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..frame import Frame
from .fields import Item, register

F_PCI = register("isotp.type", "ISO-TP frame type", "str")
F_LEN = register("isotp.len", "ISO-TP message length")
F_SN = register("isotp.sn", "Consecutive frame sequence number")
F_FS = register("isotp.fc.status", "Flow control status", "str")
F_BS = register("isotp.fc.bs", "Flow control block size")
F_ST = register("isotp.fc.stmin", "Flow control separation time (raw)")
F_ADDR = register("isotp.ext_addr", "Extended address byte")
F_PAD = register("isotp.padding", "Padding byte value")
F_DONE = register("isotp.reassembled", "Message complete in this frame", "bool")
F_FRAMES = register("isotp.frames", "Frames in reassembled message", "str")
F_PROTO = register("isotp", "ISO-TP", "proto")
register("isotp.error", "ISO-TP sequence or length error", "str")

FC_STATUS = {0: "ContinueToSend", 1: "Wait", 2: "Overflow"}


def is_diag_id(frame: Frame) -> bool:
    i = frame.arbitration_id
    if frame.extended:
        return (i >> 16) & 0xFFFF in (0x18DA, 0x18DB) or ((i >> 16) & 0xFF in (0xDA, 0xDB) and (i >> 24) & 0x3 == 0)
    return i == 0x7DF or 0x7E0 <= i <= 0x7EF


def stmin_seconds(raw: int) -> float:
    if raw <= 0x7F:
        return raw / 1000
    if 0xF1 <= raw <= 0xF9:
        return (raw - 0xF0) / 10000
    return 0.127


@dataclass(slots=True)
class IsoTpEvent:
    kind: str  # SF, FF, CF, FC
    offset: int  # payload start within the CAN data (after addressing byte and PCI)
    total: int = 0
    sn: int = 0
    fc_status: int = 0
    bs: int = 0
    stmin: int = 0
    ext_addr: int | None = None
    padding: int | None = None
    complete: bool = False
    payload: bytes = b""  # the full message when complete
    frames: list[int] = field(default_factory=list)
    error: str = ""
    peer: int | None = None  # id of the partner channel once learned


@dataclass(slots=True)
class _Pending:
    total: int
    buf: bytearray
    next_sn: int
    frames: list[int]
    started: float


class IsoTpReassembler:
    def __init__(
        self, extended_addressing: set[int] | None = None, extra_ids: set[int] | None = None, learn: bool = True
    ) -> None:
        self.extended_addressing = extended_addressing or set()
        self.extra_ids = set(extra_ids or ())
        self.learn = learn
        self.learned: dict[int, int] = {}  # id -> peer id
        self.pending: dict[tuple[str, int, int | None], _Pending] = {}
        self._candidate_ff: dict[int, float] = {}  # id -> time of a First Frame on an unconfirmed id
        self._awaiting_cf: dict[int, tuple[float, int]] = {}  # id -> (flow control time, flow control id)

    def is_candidate(self, frame: Frame) -> bool:
        return is_diag_id(frame) or frame.arbitration_id in self.extra_ids or frame.arbitration_id in self.learned

    def feed(self, index: int, frame: Frame) -> IsoTpEvent | None:
        if frame.remote or frame.error or not frame.data:
            return None
        data = frame.data
        known = self.is_candidate(frame)
        ext = frame.arbitration_id in self.extended_addressing
        base = 1 if ext else 0
        if len(data) <= base:
            return None
        pci = data[base] >> 4
        if not known:
            if not self.learn:
                return None
            # Learn a pair only from the full handshake: First Frame on A, Flow Control on B within 250 ms,
            # then Consecutive Frame SN=1 on A within 250 ms of that. Counters and noise rarely satisfy all three.
            fid = frame.arbitration_id
            if pci == 1 and len(data) >= 8 and 7 < (((data[base] & 0xF) << 8) | data[base + 1]) <= 4095:
                self._candidate_ff[fid] = frame.timestamp
                self._start(index, frame, base, ext)
                return None
            if pci == 3 and (data[base] & 0xF) <= 2 and len(data) >= base + 3:
                for cand, ts in list(self._candidate_ff.items()):
                    if cand != fid and 0 <= frame.timestamp - ts <= 0.25:
                        self._awaiting_cf[cand] = (frame.timestamp, fid)
                        del self._candidate_ff[cand]
                return None
            if pci == 2 and fid in self._awaiting_cf:
                fc_ts, peer = self._awaiting_cf.pop(fid)
                if (
                    (data[base] & 0xF) == 1
                    and 0 <= frame.timestamp - fc_ts <= 0.25
                    and self._key(frame, ext) in self.pending
                ):
                    self.learned[fid] = peer
                    self.learned[peer] = fid
                    known = True
            if not known:
                if len(self._candidate_ff) > 512:
                    self._candidate_ff.clear()
                return None
        ev = self._decode(index, frame, base, ext)
        if ev is not None:
            ev.peer = self.learned.get(frame.arbitration_id)
        return ev

    def _key(self, frame: Frame, ext: bool) -> tuple[str, int, int | None]:
        return (frame.channel, frame.arbitration_id, frame.data[0] if ext else None)

    def _start(self, index: int, frame: Frame, base: int, ext: bool) -> None:
        data = frame.data
        total = ((data[base] & 0xF) << 8) | data[base + 1]
        off = base + 2
        if total == 0 and len(data) >= base + 6:
            total = int.from_bytes(data[base + 2 : base + 6], "big")
            off = base + 6
        self.pending[self._key(frame, ext)] = _Pending(total, bytearray(data[off:]), 1, [index], frame.timestamp)

    def _decode(self, index: int, frame: Frame, base: int, ext: bool) -> IsoTpEvent | None:
        data = frame.data
        pci_byte = data[base]
        pci = pci_byte >> 4
        ext_addr = data[0] if ext else None
        key = self._key(frame, ext)
        if pci == 0:
            length = pci_byte & 0xF
            off = base + 1
            if length == 0 and len(data) > 8:  # CAN FD single frame escape
                length = data[base + 1]
                off = base + 2
            if length == 0 or off + length > len(data):
                return None
            payload = bytes(data[off : off + length])
            pad = data[off + length :]
            padding = pad[0] if pad and all(b == pad[0] for b in pad) else None
            return IsoTpEvent(
                "SF", off, length, ext_addr=ext_addr, padding=padding, complete=True, payload=payload, frames=[index]
            )
        if pci == 1:
            if len(data) < base + 2:
                return None
            had = key in self.pending
            self._start(index, frame, base, ext)
            p = self.pending[key]
            off = len(data) - len(p.buf)
            return IsoTpEvent(
                "FF", off, p.total, ext_addr=ext_addr, frames=[index], error="previous message abandoned" if had else ""
            )
        if pci == 2:
            sn = pci_byte & 0xF
            cur = self.pending.get(key)
            if cur is None:
                return IsoTpEvent(
                    "CF",
                    base + 1,
                    sn=sn,
                    ext_addr=ext_addr,
                    frames=[index],
                    error="consecutive frame without first frame",
                )
            error = ""
            if sn != cur.next_sn:
                error = f"expected SN {cur.next_sn}, got {sn}"
            cur.next_sn = (sn + 1) & 0xF
            cur.frames.append(index)
            need = cur.total - len(cur.buf)
            chunk = data[base + 1 :]
            cur.buf += chunk[:need]
            if len(cur.buf) >= cur.total:
                del self.pending[key]
                pad = chunk[need:]
                padding = pad[0] if pad and all(b == pad[0] for b in pad) else None
                return IsoTpEvent(
                    "CF",
                    base + 1,
                    cur.total,
                    sn=sn,
                    ext_addr=ext_addr,
                    padding=padding,
                    complete=True,
                    payload=bytes(cur.buf),
                    frames=list(cur.frames),
                    error=error,
                )
            return IsoTpEvent("CF", base + 1, cur.total, sn=sn, ext_addr=ext_addr, frames=list(cur.frames), error=error)
        if pci == 3:
            if len(data) < base + 3:
                return None
            return IsoTpEvent(
                "FC",
                base + 3,
                fc_status=pci_byte & 0xF,
                bs=data[base + 1],
                stmin=data[base + 2],
                ext_addr=ext_addr,
                frames=[index],
            )
        return None


def dissect(ev: IsoTpEvent, frame: Frame) -> tuple[Item, str]:
    base = 1 if ev.ext_addr is not None else 0
    names = {"SF": "Single Frame", "FF": "First Frame", "CF": "Consecutive Frame", "FC": "Flow Control"}
    root = Item(F_PROTO, f"ISO 15765-2 (ISO-TP), {names[ev.kind]}", offset=0, length=len(frame.data))
    if ev.ext_addr is not None:
        root.add(F_ADDR, f"Extended address: 0x{ev.ext_addr:02X}", ev.ext_addr, 0, 1)
    root.add(F_PCI, f"Frame type: {names[ev.kind]} ({ev.kind})", ev.kind, base, 1)
    if ev.kind == "SF":
        root.add(F_LEN, f"Length: {ev.total}", ev.total, base, ev.offset - base)
        info = f"ISO-TP SF len={ev.total}"
    elif ev.kind == "FF":
        root.add(F_LEN, f"Message length: {ev.total}", ev.total, base, ev.offset - base)
        info = f"ISO-TP First Frame, {ev.total} bytes"
    elif ev.kind == "CF":
        root.add(F_SN, f"Sequence number: {ev.sn}", ev.sn, base, 1)
        info = f"ISO-TP CF SN={ev.sn}"
    else:
        status = FC_STATUS.get(ev.fc_status, f"reserved ({ev.fc_status})")
        root.add(F_FS, f"Flow status: {status}", status, base, 1, severity="warn" if ev.fc_status == 2 else "")
        root.add(F_BS, f"Block size: {ev.bs}" + (" (no limit)" if ev.bs == 0 else ""), ev.bs, base + 1, 1)
        root.add(F_ST, f"STmin: 0x{ev.stmin:02X} ({stmin_seconds(ev.stmin) * 1000:g} ms)", ev.stmin, base + 2, 1)
        info = f"ISO-TP Flow Control {status} BS={ev.bs} STmin={stmin_seconds(ev.stmin) * 1000:g}ms"
    if ev.padding is not None:
        root.add(F_PAD, f"Padding: 0x{ev.padding:02X}", ev.padding)
    if ev.complete:
        root.add(F_DONE, f"Reassembled {ev.total} bytes in {len(ev.frames)} frame(s)", True)
        if len(ev.frames) > 1:
            root.add(
                F_FRAMES, "Frames: " + ", ".join(str(i + 1) for i in ev.frames), ",".join(str(i + 1) for i in ev.frames)
            )
    if ev.error:
        root.add("isotp.error", f"Error: {ev.error}", ev.error, severity="warn")
    return root, info
