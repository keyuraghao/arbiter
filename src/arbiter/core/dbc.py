"""A compact DBC reader, decoder, encoder and writer.

Bit numbering follows Vector's convention: little-endian (Intel, `@1`) signals give the LSB position; big-endian (Motorola, `@0`) signals give the MSB position in the sawtooth numbering where bit 7 is the MSB of byte 0.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path

SG_RE = re.compile(
    r"^\s*SG_\s+(?P<name>\w+)\s*(?P<mux>M|m\d+M?)?\s*:\s*(?P<start>\d+)\|(?P<length>\d+)@(?P<order>[01])(?P<sign>[+-])\s*"
    r'\((?P<factor>[^,]+),(?P<offset>[^)]+)\)\s*\[(?P<min>[^|]*)\|(?P<max>[^\]]*)\]\s*"(?P<unit>[^"]*)"\s*(?P<rx>.*)$'
)
BO_RE = re.compile(r"^\s*BO_\s+(?P<id>\d+)\s+(?P<name>\w+)\s*:\s*(?P<dlc>\d+)\s+(?P<tx>\w+)")


@dataclass
class Signal:
    name: str
    start: int
    length: int
    little_endian: bool = True
    signed: bool = False
    factor: float = 1.0
    offset: float = 0.0
    minimum: float = 0.0
    maximum: float = 0.0
    unit: str = ""
    receivers: list[str] = field(default_factory=list)
    multiplexer: bool = False
    mux_value: int | None = None
    is_float: bool = False
    choices: dict[int, str] = field(default_factory=dict)
    comment: str = ""

    def bit_positions(self) -> list[tuple[int, int]]:
        """(byte, bit) pairs covered by the signal, LSB first. Used by the GUI to colour the bytes a signal occupies."""
        out = []
        if self.little_endian:
            for k in range(self.length):
                b = self.start + k
                out.append((b // 8, b % 8))
        else:
            byte, bit = divmod(self.start, 8)
            pos = []
            for _ in range(self.length):
                pos.append((byte, bit))
                if bit == 0:
                    byte, bit = byte + 1, 7
                else:
                    bit -= 1
            out = list(reversed(pos))
        return out

    def raw(self, data: bytes) -> int:
        if self.little_endian:
            value = (int.from_bytes(data, "little") >> self.start) & ((1 << self.length) - 1)
        else:
            total = len(data) * 8
            byte, bit = divmod(self.start, 8)
            msb = byte * 8 + (7 - bit)
            lsb = msb + self.length - 1
            if lsb >= total:
                raise ValueError("signal extends past payload")
            value = (int.from_bytes(data, "big") >> (total - 1 - lsb)) & ((1 << self.length) - 1)
        if self.signed and value & (1 << (self.length - 1)):
            value -= 1 << self.length
        return value

    def decode(self, data: bytes) -> float:
        raw = self.raw(data)
        if self.is_float:
            raw_u = raw & ((1 << self.length) - 1)
            fmt = "<f" if self.length == 32 else "<d"
            return struct.unpack(fmt, raw_u.to_bytes(self.length // 8, "little"))[0] * self.factor + self.offset
        return raw * self.factor + self.offset

    def fits(self, length: int) -> bool:
        return all(byte < length for byte, _ in self.bit_positions())

    def encode_into(self, data: bytearray, physical: float) -> None:
        raw = int(round((physical - self.offset) / self.factor))
        raw &= (1 << self.length) - 1
        for k, (byte, bit) in enumerate(self.bit_positions()):
            if raw >> k & 1:
                data[byte] |= 1 << bit
            else:
                data[byte] &= ~(1 << bit) & 0xFF


@dataclass
class Message:
    frame_id: int
    name: str
    length: int
    extended: bool = False
    sender: str = ""
    signals: list[Signal] = field(default_factory=list)
    comment: str = ""
    cycle_ms: int | None = None

    @property
    def multiplexer(self) -> Signal | None:
        return next((s for s in self.signals if s.multiplexer), None)

    def decode(self, data: bytes) -> list[tuple[Signal, float]]:
        mux = self.multiplexer
        mux_val = mux.raw(data) if mux is not None and mux.fits(len(data)) else None
        out = []
        for s in self.signals:
            if s.mux_value is not None and s.mux_value != mux_val:
                continue
            if not s.fits(len(data)):
                continue
            out.append((s, s.decode(data)))
        return out

    def encode(self, values: dict[str, float]) -> bytes:
        buf = bytearray(self.length)
        for s in self.signals:
            if s.name in values:
                s.encode_into(buf, values[s.name])
        return bytes(buf)


@dataclass
class Database:
    messages: dict[tuple[int, bool], Message] = field(default_factory=dict)
    nodes: list[str] = field(default_factory=list)
    source: str = ""

    def lookup(self, frame_id: int, extended: bool) -> Message | None:
        return self.messages.get((frame_id, extended))

    def by_name(self, name: str) -> Message | None:
        return next((m for m in self.messages.values() if m.name == name), None)

    def signal(self, name: str) -> tuple[Message, Signal] | None:
        for m in self.messages.values():
            for s in m.signals:
                if s.name == name or f"{m.name}.{s.name}" == name:
                    return m, s
        return None

    def add(self, msg: Message) -> None:
        self.messages[(msg.frame_id, msg.extended)] = msg

    def merge(self, other: Database) -> None:
        self.messages.update(other.messages)
        self.nodes = sorted(set(self.nodes) | set(other.nodes))


def _num(text: str) -> float:
    text = text.strip()
    return float(text) if text else 0.0


def _statements(text: str):
    """Yield statements, joining lines until quotes balance and the `;` terminator is seen where one is required."""
    buf = ""
    for line in text.splitlines():
        if not buf and not line.strip():
            continue
        buf = f"{buf}\n{line}" if buf else line
        head = buf.lstrip().split(" ", 1)[0]
        if head in ("CM_", "VAL_", "BA_", "BA_DEF_", "SIG_VALTYPE_", "VAL_TABLE_", "BA_DEF_DEF_") and (
            buf.count('"') % 2 or not buf.rstrip().endswith(";")
        ):
            continue
        yield buf
        buf = ""
    if buf:
        yield buf


def loads(text: str, source: str = "") -> Database:
    db = Database(source=source)
    current: Message | None = None
    pending_float: list[tuple[int, str, int]] = []
    for stmt in _statements(text):
        s = stmt.strip()
        if s.startswith("BO_ "):
            m = BO_RE.match(s)
            if not m:
                continue
            raw_id = int(m.group("id"))
            ext = bool(raw_id & 0x80000000)
            current = Message(raw_id & 0x1FFFFFFF, m.group("name"), int(m.group("dlc")), ext, m.group("tx"))
            db.add(current)
        elif s.startswith("SG_ ") and current is not None:
            m = SG_RE.match(s)
            if not m:
                continue
            mux = m.group("mux") or ""
            sig = Signal(
                m.group("name"),
                int(m.group("start")),
                int(m.group("length")),
                m.group("order") == "1",
                m.group("sign") == "-",
                _num(m.group("factor")),
                _num(m.group("offset")),
                _num(m.group("min")),
                _num(m.group("max")),
                m.group("unit"),
                [r for r in re.split(r"[\s,]+", m.group("rx").strip()) if r and r != "Vector__XXX"],
                multiplexer=mux.startswith("M") or mux.endswith("M"),
                mux_value=int(mux[1:].rstrip("M")) if mux.startswith("m") else None,
            )
            current.signals.append(sig)
        elif s.startswith("BU_"):
            db.nodes = s.split(":", 1)[1].split()
            current = None
        elif s.startswith("CM_"):
            m = re.match(r'CM_\s+(BO_|SG_)\s+(\d+)\s*(\w+)?\s*"(.*)"\s*;', s, re.S)
            if m:
                rid = int(m.group(2))
                msg = db.lookup(rid & 0x1FFFFFFF, bool(rid & 0x80000000))
                if msg and m.group(1) == "BO_":
                    msg.comment = m.group(4)
                elif msg:
                    sg = next((x for x in msg.signals if x.name == m.group(3)), None)
                    if sg:
                        sg.comment = m.group(4)
        elif s.startswith("VAL_ ") and not s.startswith("VAL_TABLE_"):
            m = re.match(r"VAL_\s+(\d+)\s+(\w+)\s+(.*);", s, re.S)
            if m:
                rid = int(m.group(1))
                msg = db.lookup(rid & 0x1FFFFFFF, bool(rid & 0x80000000))
                sg = next((x for x in msg.signals if x.name == m.group(2)), None) if msg else None
                if sg:
                    sg.choices = {int(k): v for k, v in re.findall(r'(-?\d+)\s+"([^"]*)"', m.group(3))}
        elif s.startswith("BA_ ") and "GenMsgCycleTime" in s:
            m = re.match(r'BA_\s+"GenMsgCycleTime"\s+BO_\s+(\d+)\s+(\d+)', s)
            if m:
                rid = int(m.group(1))
                msg = db.lookup(rid & 0x1FFFFFFF, bool(rid & 0x80000000))
                if msg:
                    msg.cycle_ms = int(m.group(2))
        elif s.startswith("SIG_VALTYPE_"):
            m = re.match(r"SIG_VALTYPE_\s+(\d+)\s+(\w+)\s*:?\s*(\d)", s)
            if m:
                pending_float.append((int(m.group(1)), m.group(2), int(m.group(3))))
    for rid, name, kind in pending_float:
        msg = db.lookup(rid & 0x1FFFFFFF, bool(rid & 0x80000000))
        sg = next((x for x in msg.signals if x.name == name), None) if msg else None
        if sg and kind in (1, 2):
            sg.is_float = True
    return db


def load(path: str | Path) -> Database:
    p = Path(path)
    return loads(p.read_text(encoding="utf-8", errors="replace"), str(p))


def _g(v: float) -> str:
    return f"{v:.10g}"


def dumps(db: Database) -> str:
    nodes = sorted(set(db.nodes) | {m.sender for m in db.messages.values() if m.sender and m.sender != "Vector__XXX"})
    lines = [
        'VERSION ""',
        "",
        "NS_ :",
        "    CM_",
        "    BA_DEF_",
        "    BA_",
        "    VAL_",
        "    BA_DEF_DEF_",
        "    SIG_VALTYPE_",
        "",
        "BS_:",
        "",
        "BU_: " + " ".join(nodes),
        "",
    ]
    tail: list[str] = []
    cycles: list[str] = []
    for msg in sorted(db.messages.values(), key=lambda m: m.frame_id):
        rid = msg.frame_id | (0x80000000 if msg.extended else 0)
        lines.append(f"BO_ {rid} {msg.name}: {msg.length} {msg.sender or 'Vector__XXX'}")
        for s in msg.signals:
            mux = " M" if s.multiplexer else (f" m{s.mux_value}" if s.mux_value is not None else "")
            rx = ",".join(s.receivers) or "Vector__XXX"
            lines.append(
                f" SG_ {s.name}{mux} : {s.start}|{s.length}@{1 if s.little_endian else 0}{'-' if s.signed else '+'} "
                f'({_g(s.factor)},{_g(s.offset)}) [{_g(s.minimum)}|{_g(s.maximum)}] "{s.unit}" {rx}'
            )
            if s.comment:
                tail.append(f'CM_ SG_ {rid} {s.name} "{s.comment}";')
            if s.choices:
                tail.append(
                    f"VAL_ {rid} {s.name} " + " ".join(f'{k} "{v}"' for k, v in sorted(s.choices.items())) + " ;"
                )
        if msg.comment:
            tail.insert(0, f'CM_ BO_ {rid} "{msg.comment}";')
        if msg.cycle_ms:
            cycles.append(f'BA_ "GenMsgCycleTime" BO_ {rid} {msg.cycle_ms};')
        lines.append("")
    if cycles:
        tail.append('BA_DEF_ BO_  "GenMsgCycleTime" INT 0 65535;')
        tail.append('BA_DEF_DEF_  "GenMsgCycleTime" 0;')
        tail.extend(cycles)
    return "\n".join(lines + tail) + "\n"


def save(db: Database, path: str | Path) -> None:
    Path(path).write_text(dumps(db), encoding="utf-8")
