"""Passive CAN fingerprinting in the style of c0f (CAN of Fingers, Chapter 11): identify a vehicle without transmitting."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..frame import Frame


@dataclass
class Fingerprint:
    make: str = "Unknown"
    model: str = "Unknown"
    year: str = "Unknown"
    trim: str = "Unknown"
    dynamic: bool = False
    padding: str | None = None
    common: list[str] = field(default_factory=list)
    main_id: str = ""
    main_interval: float = 0.0
    sample_size: int = 0
    id_count: int = 0
    intervals: dict[str, float] = field(default_factory=dict)

    def to_c0f(self) -> dict:
        """The JSON shape c0f prints (Make, Model, Year, Trim, Dynamic, Padding, Common, MainID, MainInterval)."""
        out = {
            "Make": self.make,
            "Model": self.model,
            "Year": self.year,
            "Trim": self.trim,
            "Dynamic": "true" if self.dynamic else "false",
            "Common": [{"ID": i} for i in self.common],
            "MainID": self.main_id,
            "MainInterval": str(self.main_interval),
        }
        if self.padding:
            out["Padding"] = self.padding
        return out

    def to_dict(self) -> dict:
        return asdict(self)


def fingerprint(frames: Iterable[Frame], tolerance: float = 0.02) -> Fingerprint:
    counts: Counter = Counter()
    first: dict[str, float] = {}
    last: dict[str, float] = {}
    dlcs: set[int] = set()
    pad_votes: Counter = Counter()
    n = 0
    for f in frames:
        if f.error or f.remote:
            continue
        n += 1
        ident = f.id_str()
        counts[ident] += 1
        first.setdefault(ident, f.timestamp)
        last[ident] = f.timestamp
        dlcs.add(f.dlc)
        d = f.data
        if len(d) == 8 and d[-1] == d[-2] and d[-1] in (0x00, 0xFF, 0xAA, 0x55, 0xCC):
            pad_votes[d[-1]] += 1
    fp = Fingerprint(sample_size=n, id_count=len(counts))
    if not counts:
        return fp
    fp.dynamic = dlcs != {8}
    if pad_votes and not fp.dynamic:
        value, votes = pad_votes.most_common(1)[0]
        if votes >= 0.3 * n:
            fp.padding = f"0x{value:02X}"
    intervals = {i: (last[i] - first[i]) / (c - 1) for i, c in counts.items() if c > 1}
    fp.intervals = {i: round(v, 6) for i, v in sorted(intervals.items())}
    top = max(counts.values())
    common = [i for i, c in counts.items() if c >= top * (1 - tolerance)]
    fp.common = sorted(common)
    main = min(common, key=lambda i: intervals.get(i, 1e9))
    fp.main_id, fp.main_interval = main, intervals.get(main, 0.0)
    return fp


def similarity(a: Fingerprint, b: Fingerprint, tolerance: float = 0.15) -> float:
    sa, sb = set(a.common), set(b.common)
    jac = len(sa & sb) / len(sa | sb) if sa | sb else 0.0
    shared = set(a.intervals) & set(b.intervals)
    timing = 0.0
    if shared:
        ok = sum(1 for i in shared if abs(a.intervals[i] - b.intervals[i]) <= tolerance * max(a.intervals[i], 1e-6))
        timing = ok / len(shared)
    all_ids = set(a.intervals) | set(b.intervals)
    overlap = len(shared) / len(all_ids) if all_ids else 0.0
    flags = (1.0 if a.dynamic == b.dynamic else 0.0) * 0.5 + (1.0 if a.padding == b.padding else 0.0) * 0.5
    return round(0.35 * jac + 0.3 * overlap + 0.25 * timing + 0.1 * flags, 4)


class FingerprintDB:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.entries: list[Fingerprint] = []
        if self.path.exists():
            try:
                raw = json.loads(self.path.read_text(encoding="utf-8"))
                self.entries = [
                    Fingerprint(**{k: v for k, v in e.items() if k in Fingerprint.__dataclass_fields__}) for e in raw
                ]
            except (ValueError, TypeError):
                self.entries = []

    def add(self, fp: Fingerprint) -> None:
        self.entries.append(fp)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps([e.to_dict() for e in self.entries], indent=2), encoding="utf-8")

    def match(self, fp: Fingerprint, tolerance: float = 0.15) -> list[tuple[float, Fingerprint]]:
        return sorted(((similarity(fp, e, tolerance), e) for e in self.entries), key=lambda x: -x[0])
