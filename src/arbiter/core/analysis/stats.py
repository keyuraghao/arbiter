"""Per-identifier statistics and the cansniffer-style bus map: counts, timing, changed bytes and bit-flip heat."""

from __future__ import annotations

import math
from collections.abc import Iterable
from dataclasses import dataclass, field

from ..frame import Frame

Key = tuple[str, int, bool]


@dataclass
class IdStats:
    channel: str
    can_id: int
    extended: bool
    count: int = 0
    first: float = 0.0
    last: float = 0.0
    _mean: float = 0.0
    _m2: float = 0.0
    _n: int = 0
    min_gap: float = math.inf
    max_gap: float = 0.0
    dlcs: set[int] = field(default_factory=set)
    data: bytes = b""
    prev: bytes = b""
    changed_at: list[float] = field(default_factory=list)  # per byte, last time it changed
    byte_changes: list[int] = field(default_factory=list)
    bit_flips: list[int] = field(default_factory=list)  # per bit, LSB of byte 0 is index 0
    distinct: list[int] = field(default_factory=list)  # per byte: 256-bit set of values seen
    byte_min: list[int] = field(default_factory=list)
    byte_max: list[int] = field(default_factory=list)
    tx: int = 0
    labels: dict[str, int] = field(default_factory=dict)

    @property
    def id_str(self) -> str:
        return f"{self.can_id:08X}" if self.extended else f"{self.can_id:03X}"

    @property
    def period(self) -> float:
        """Mean inter-arrival time in seconds (0 when seen fewer than twice)."""
        return self._mean if self._n else 0.0

    @property
    def jitter(self) -> float:
        return math.sqrt(self._m2 / (self._n - 1)) if self._n > 1 else 0.0

    def add(self, f: Frame) -> None:
        if self.count:
            gap = f.timestamp - self.last
            self._n += 1
            delta = gap - self._mean
            self._mean += delta / self._n
            self._m2 += delta * (gap - self._mean)
            self.min_gap = min(self.min_gap, gap)
            self.max_gap = max(self.max_gap, gap)
        else:
            self.first = f.timestamp
        self.count += 1
        self.last = f.timestamp
        self.dlcs.add(f.dlc)
        if f.tx:
            self.tx += 1
        if f.label:
            self.labels[f.label] = self.labels.get(f.label, 0) + 1
        d = f.data
        n = len(d)
        if n > len(self.distinct):
            grow = n - len(self.distinct)
            self.changed_at += [0.0] * grow
            self.byte_changes += [0] * grow
            self.bit_flips += [0] * (8 * grow)
            self.distinct += [0] * grow
            self.byte_min += [255] * grow
            self.byte_max += [0] * grow
        old = self.data
        for i, b in enumerate(d):
            self.distinct[i] |= 1 << b
            self.byte_min[i] = min(self.byte_min[i], b)
            self.byte_max[i] = max(self.byte_max[i], b)
            if self.count > 1 and i < len(old) and old[i] != b:
                self.changed_at[i] = f.timestamp
                self.byte_changes[i] += 1
                x = old[i] ^ b
                while x:
                    low = x & -x
                    self.bit_flips[8 * i + low.bit_length() - 1] += 1
                    x ^= low
        self.prev, self.data = old, d

    def distinct_count(self, i: int) -> int:
        return bin(self.distinct[i]).count("1") if i < len(self.distinct) else 0

    def to_dict(self) -> dict:
        return {
            "id": self.id_str,
            "channel": self.channel,
            "count": self.count,
            "period_ms": round(self.period * 1000, 3),
            "jitter_ms": round(self.jitter * 1000, 3),
            "min_gap_ms": round(self.min_gap * 1000, 3) if self.min_gap != math.inf else None,
            "dlc": sorted(self.dlcs),
            "last_data": self.data.hex(" ").upper(),
            "byte_changes": self.byte_changes,
            "distinct_values": [self.distinct_count(i) for i in range(len(self.distinct))],
            "tx": self.tx,
            **({"labels": self.labels} if self.labels else {}),
        }


class BusMap:
    """Grouped-by-id view, fed incrementally (live) or from a frame list (offline)."""

    def __init__(self) -> None:
        self.ids: dict[Key, IdStats] = {}
        self.total = 0
        self.first = 0.0
        self.last = 0.0

    def add(self, f: Frame) -> IdStats:
        key = (f.channel, f.arbitration_id, f.extended)
        st = self.ids.get(key)
        if st is None:
            st = self.ids[key] = IdStats(f.channel, f.arbitration_id, f.extended)
        st.add(f)
        if not self.total:
            self.first = f.timestamp
        self.total += 1
        self.last = f.timestamp
        return st

    def extend(self, frames: Iterable[Frame]) -> BusMap:
        for f in frames:
            if not f.error:
                self.add(f)
        return self

    def sorted(self, by: str = "id") -> list[IdStats]:
        keyf = {
            "id": lambda s: (s.channel, s.extended, s.can_id),
            "count": lambda s: -s.count,
            "period": lambda s: s.period or 1e9,
            "changes": lambda s: -sum(s.byte_changes),
        }.get(by, lambda s: (s.channel, s.extended, s.can_id))
        return sorted(self.ids.values(), key=keyf)

    def table(self) -> list[dict]:
        duration = max(1e-9, self.last - self.first)
        rows = []
        for s in self.sorted():
            d = s.to_dict()
            d["share_pct"] = round(100 * s.count / max(1, self.total), 2)
            d["rate_hz"] = round(s.count / duration, 2) if s.count > 1 else 0.0
            rows.append(d)
        return rows
