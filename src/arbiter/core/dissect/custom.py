"""User-defined protocols for buses Arbiter has no built-in dissector for.

A protocol file is JSON. Each message matches frames by id and mask and lists fields by bit position, so any proprietary or new CAN protocol becomes dissectable, filterable (`<proto>.<field>`) and plottable without writing code:

    {
      "name": "acme", "title": "ACME Body Bus",
      "messages": [
        {"name": "DoorStatus", "id": "0x19B", "mask": "0x7FF", "extended": false,
         "summary": "doors={doors} lock={locked}",
         "fields": [
           {"name": "doors", "start_bit": 16, "length": 4},
           {"name": "locked", "start_bit": 20, "length": 1, "values": {"0": "unlocked", "1": "locked"}},
           {"name": "speed", "start_byte": 3, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h"}
         ]}
      ]
    }

`start_bit` counts from the LSB of byte 0 upward (Intel numbering); `start_byte` is shorthand for start_bit = 8 * start_byte. `endian: big` reads the bytes most significant first starting at that byte.
"""

from __future__ import annotations

import json
import keyword
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..frame import Frame
from .fields import Item, register

NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class ProtocolError(ValueError):
    pass


def _int(v: Any, what: str) -> int:
    try:
        return v if isinstance(v, int) and not isinstance(v, bool) else int(str(v), 0)
    except ValueError as exc:
        raise ProtocolError(f"{what}: {v!r} is not an integer") from exc


@dataclass
class CustomField:
    name: str
    start_bit: int
    length: int
    big_endian: bool = False
    signed: bool = False
    scale: float = 1.0
    offset: float = 0.0
    unit: str = ""
    values: dict[int, str] = field(default_factory=dict)

    def extract(self, data: bytes) -> int | None:
        if self.big_endian:
            first = self.start_bit // 8
            nbytes = (self.length + 7) // 8
            if first + nbytes > len(data):
                return None
            raw = int.from_bytes(data[first : first + nbytes], "big") >> (nbytes * 8 - self.length)
        else:
            if self.start_bit + self.length > len(data) * 8:
                return None
            raw = int.from_bytes(data, "little") >> self.start_bit
        raw &= (1 << self.length) - 1
        if self.signed and raw >> (self.length - 1):
            raw -= 1 << self.length
        return raw

    def byte_span(self) -> tuple[int, int]:
        first = self.start_bit // 8
        last = (self.start_bit + self.length - 1) // 8
        return first, last - first + 1


@dataclass
class CustomMessage:
    name: str
    can_id: int
    mask: int
    extended: bool | None
    fields: list[CustomField]
    summary: str = ""
    min_length: int = 0

    def matches(self, frame: Frame) -> bool:
        if self.extended is not None and frame.extended != self.extended:
            return False
        return (frame.arbitration_id & self.mask) == (self.can_id & self.mask) and len(frame.data) >= self.min_length


@dataclass
class CustomProtocol:
    name: str
    title: str
    messages: list[CustomMessage]
    source: str = ""

    def match(self, frame: Frame) -> CustomMessage | None:
        return next((m for m in self.messages if m.matches(frame)), None)

    def register_fields(self) -> None:
        register(self.name, self.title, "proto")
        register(f"{self.name}.message", f"{self.title} message", "str")
        for m in self.messages:
            for f in m.fields:
                register(
                    f"{self.name}.{f.name}", f"{self.title} {f.name}" + (f" [{f.unit}]" if f.unit else ""), "float"
                )

    def dissect(self, frame: Frame) -> tuple[Item, str] | None:
        msg = self.match(frame)
        if msg is None:
            return None
        root = Item(self.name, f"{self.title}, {msg.name}", offset=0, length=len(frame.data))
        root.add(f"{self.name}.message", f"Message: {msg.name}", msg.name)
        values: dict[str, str] = {}
        for f in msg.fields:
            raw = f.extract(frame.data)
            if raw is None:
                values[f.name] = "?"
                continue
            phys = raw * f.scale + f.offset
            text = f.values.get(raw, "")
            pretty = text or (f"{phys:g}" + (f" {f.unit}" if f.unit else ""))
            first, n = f.byte_span()
            root.add(f"{self.name}.{f.name}", f"{f.name}: {pretty}" + (f" ({raw})" if text else ""), phys, first, n)
            values[f.name] = text or f"{phys:g}"
        try:
            info = (
                msg.summary.format_map(_Defaulting(values))
                if msg.summary
                else " ".join(f"{k}={v}" for k, v in values.items())
            )
        except (ValueError, IndexError):
            info = " ".join(f"{k}={v}" for k, v in values.items())
        return root, f"{self.title} {msg.name}: {info}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "title": self.title,
            "messages": [
                {
                    "name": m.name,
                    "id": f"0x{m.can_id:X}",
                    "mask": f"0x{m.mask:X}",
                    "extended": m.extended,
                    "summary": m.summary,
                    "fields": [
                        {
                            "name": f.name,
                            "start_bit": f.start_bit,
                            "length": f.length,
                            "endian": "big" if f.big_endian else "little",
                            "signed": f.signed,
                            "scale": f.scale,
                            "offset": f.offset,
                            "unit": f.unit,
                            "values": {str(k): v for k, v in f.values.items()},
                        }
                        for f in m.fields
                    ],
                }
                for m in self.messages
            ],
        }


class _Defaulting(dict):
    def __missing__(self, key: str) -> str:
        return "?"


def from_dict(spec: dict[str, Any], source: str = "") -> CustomProtocol:
    """Validate a protocol spec. Every error names the message and field so the settings editor can point at it."""
    if not isinstance(spec, dict):
        raise ProtocolError("protocol definition must be a JSON object")
    name = str(spec.get("name", "")).strip()
    if not NAME_RE.match(name):
        raise ProtocolError("protocol 'name' must be an identifier such as acme_body (it becomes the filter prefix)")
    if keyword.iskeyword(name) or name in ("contains", "matches", "eq", "ne", "lt", "le", "gt", "ge"):
        raise ProtocolError(f"protocol name {name!r} is a reserved word")
    if name in ("can", "frame", "isotp", "uds", "obd", "j1939", "canopen", "dbc"):
        raise ProtocolError(f"protocol name {name!r} is reserved by a built-in dissector")
    msgs_spec = spec.get("messages")
    if not isinstance(msgs_spec, list) or not msgs_spec:
        raise ProtocolError("'messages' must be a non-empty list")
    messages = []
    for i, m in enumerate(msgs_spec):
        where = f"message {i + 1}"
        if not isinstance(m, dict):
            raise ProtocolError(f"{where} must be an object")
        mname = str(m.get("name", f"msg{i + 1}"))
        where = f"message {mname!r}"
        can_id = _int(m.get("id"), f"{where} id")
        ext = m.get("extended")
        limit = 0x1FFFFFFF if ext or can_id > 0x7FF else 0x7FF
        mask = _int(m.get("mask", hex(limit)), f"{where} mask")
        if not 0 <= can_id <= 0x1FFFFFFF:
            raise ProtocolError(f"{where} id is outside the 29-bit range")
        fields_spec = m.get("fields", [])
        if not isinstance(fields_spec, list):
            raise ProtocolError(f"{where} 'fields' must be a list")
        fields_out = []
        min_len = 0
        seen: set[str] = set()
        for j, f in enumerate(fields_spec):
            if not isinstance(f, dict):
                raise ProtocolError(f"{where} field {j + 1} must be an object")
            fname = str(f.get("name", ""))
            if not NAME_RE.match(fname):
                raise ProtocolError(f"{where} field {j + 1} needs an identifier name")
            if fname in seen:
                raise ProtocolError(f"{where} repeats field {fname!r}")
            seen.add(fname)
            if "start_bit" in f:
                start = _int(f["start_bit"], f"{fname} start_bit")
            else:
                start = 8 * _int(f.get("start_byte", 0), f"{fname} start_byte")
            length = _int(f.get("length", 8), f"{fname} length")
            if not 1 <= length <= 64 or start < 0 or start + length > 512:
                raise ProtocolError(f"field {fname!r} must be 1-64 bits inside a 64-byte payload")
            try:
                scale = float(f.get("scale", 1.0))
                off = float(f.get("offset", 0.0))
            except (TypeError, ValueError) as exc:
                raise ProtocolError(f"field {fname!r} scale and offset must be numbers") from exc
            vals = f.get("values", {}) or {}
            if not isinstance(vals, dict):
                raise ProtocolError(f"field {fname!r} 'values' must map numbers to names")
            cf = CustomField(
                fname,
                start,
                length,
                str(f.get("endian", "little")).lower() == "big",
                bool(f.get("signed", False)),
                scale,
                off,
                str(f.get("unit", "")),
                {_int(k, f"{fname} value key"): str(v) for k, v in vals.items()},
            )
            fields_out.append(cf)
            first, n = cf.byte_span()
            min_len = max(min_len, first + n)
        messages.append(
            CustomMessage(
                mname, can_id, mask, ext if ext is None else bool(ext), fields_out, str(m.get("summary", "")), min_len
            )
        )
    return CustomProtocol(name, str(spec.get("title", name)), messages, source)


def load(path: str | Path) -> CustomProtocol:
    p = Path(path)
    try:
        spec = json.loads(p.read_text(encoding="utf-8"))
    except ValueError as exc:
        raise ProtocolError(f"{p.name}: invalid JSON ({exc})") from exc
    return from_dict(spec, str(p))


def save(proto: CustomProtocol, path: str | Path) -> None:
    Path(path).write_text(json.dumps(proto.to_dict(), indent=2), encoding="utf-8")
