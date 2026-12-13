"""Protocol tree and the field registry that display filters are written against."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

FIELDS: dict[str, FieldDef] = {}


@dataclass(frozen=True, slots=True)
class FieldDef:
    abbrev: str
    name: str
    kind: str  # int, float, bytes, str, bool, proto
    description: str = ""


def register(abbrev: str, name: str, kind: str = "int", description: str = "") -> str:
    FIELDS[abbrev] = FieldDef(abbrev, name, kind, description)
    return abbrev


@dataclass(slots=True)
class Item:
    """One line of the protocol tree. `offset`/`length` locate the bytes in `source` ("frame" payload or "reassembled" ISO-TP payload)."""

    abbrev: str
    label: str
    value: Any = None
    offset: int = -1
    length: int = 0
    source: str = "frame"
    children: list[Item] = field(default_factory=list)
    severity: str = ""  # expert severity attached to this item: note, warn, error

    def add(
        self,
        abbrev: str,
        label: str,
        value: Any = None,
        offset: int = -1,
        length: int = 0,
        source: str | None = None,
        severity: str = "",
    ) -> Item:
        child = Item(abbrev, label, value, offset, length, self.source if source is None else source, severity=severity)
        self.children.append(child)
        return child

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    def to_dict(self) -> dict:
        out: dict[str, Any] = {"field": self.abbrev, "label": self.label}
        if self.value is not None:
            v = self.value
            out["value"] = v.hex() if isinstance(v, (bytes, bytearray)) else v
        if self.offset >= 0:
            out["offset"], out["length"], out["source"] = self.offset, self.length, self.source
        if self.severity:
            out["severity"] = self.severity
        if self.children:
            out["children"] = [c.to_dict() for c in self.children]
        return out


@dataclass(slots=True)
class Dissection:
    index: int
    protocol: str
    info: str
    tree: list[Item]
    reassembled: bytes | None = None

    def fields(self) -> dict[str, list[Any]]:
        out: dict[str, list[Any]] = {}
        for root in self.tree:
            for item in root.walk():
                if item.abbrev:
                    out.setdefault(item.abbrev, []).append(True if item.value is None else item.value)
        return out

    def to_dict(self) -> dict:
        d: dict[str, Any] = {
            "index": self.index,
            "protocol": self.protocol,
            "info": self.info,
            "tree": [t.to_dict() for t in self.tree],
        }
        if self.reassembled is not None:
            d["reassembled"] = self.reassembled.hex()
        return d
