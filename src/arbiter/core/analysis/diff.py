"""Baseline-versus-action differencing: the door-unlock hunt from Chapter 5 without manual halving.

Record a baseline with no action, record again while doing the action, and the bits that were stable in the baseline but changed in the action capture float to the top.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

from ..frame import Frame

Key = tuple[int, bool]


@dataclass
class IdProfile:
    count: int = 0
    seen: list[int] = field(default_factory=list)  # per byte, 256-bit set of values
    varying_bits: int = 0  # bits that took both values
    ones: int = 0
    zeros: int = 0
    dlcs: set[int] = field(default_factory=set)

    def add(self, data: bytes, dlc: int) -> None:
        self.count += 1
        self.dlcs.add(dlc)
        while len(self.seen) < len(data):
            self.seen.append(0)
        word = int.from_bytes(data, "little")
        self.ones |= word
        self.zeros |= ~word & ((1 << (8 * len(data))) - 1)
        for i, b in enumerate(data):
            self.seen[i] |= 1 << b
        self.varying_bits = self.ones & self.zeros


def _lo(mask: int) -> int:
    return (mask & -mask).bit_length() - 1


def _hi(mask: int) -> int:
    return mask.bit_length() - 1


def _extends(novel: list[int], lo: int, hi: int) -> bool:
    above = sorted(v for v in novel if v > hi)
    below = sorted((v for v in novel if v < lo), reverse=True)
    if len(above) + len(below) != len(novel):
        return False  # a new value inside the old range is a real pattern change
    for run, edge, sign in ((above, hi, 1), (below, lo, -1)):
        if not run:
            continue
        # one or two steps past the edge, or a longer contiguous run that may start a little further out
        # (values skipped in a gap between the two windows)
        first_gap = (run[0] - edge) * sign
        if first_gap > (16 if len(run) >= 3 else 2):
            return False
        for a, b in zip(run, run[1:], strict=False):
            if (b - a) * sign > 2:
                return False
    return True


def profile(frames: Iterable[Frame]) -> dict[Key, IdProfile]:
    out: dict[Key, IdProfile] = {}
    for f in frames:
        if f.error or f.remote:
            continue
        out.setdefault((f.arbitration_id, f.extended), IdProfile()).add(f.data, f.dlc)
    return out


@dataclass
class DiffEntry:
    can_id: int
    extended: bool
    kind: str  # new_id, missing_id, new_bits, new_values, dlc_change
    score: float
    bits: list[tuple[int, int]] = field(default_factory=list)  # (byte, bit)
    values: dict[int, list[int]] = field(default_factory=dict)  # byte -> values never seen in baseline
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "id": f"0x{self.can_id:X}",
            "extended": self.extended,
            "kind": self.kind,
            "score": round(self.score, 3),
            "bits": [{"byte": b, "bit": k} for b, k in self.bits],
            "new_values": {str(k): [f"0x{v:02X}" for v in vs] for k, vs in self.values.items()},
            "detail": self.detail,
        }


def diff(baseline: Iterable[Frame], action: Iterable[Frame]) -> list[DiffEntry]:
    base, act = profile(baseline), profile(action)
    out: list[DiffEntry] = []
    for key, p in act.items():
        cid, ext = key
        b = base.get(key)
        if b is None:
            out.append(
                DiffEntry(cid, ext, "new_id", 100.0 + p.count, detail=f"only in action capture ({p.count} frames)")
            )
            continue
        nbits = 8 * min(len(p.seen), len(b.seen))
        mask = (1 << nbits) - 1
        # A bit counts when it took a value never seen in the baseline: this catches both bits that toggle during the
        # action and latched state changes (doors stay unlocked) that are constant inside the action window.
        newly = ((p.ones & ~b.ones) | (p.zeros & ~b.zeros)) & mask
        bits = [(k // 8, k % 8) for k in range(nbits) if newly >> k & 1]
        values = {}
        for i in range(min(len(p.seen), len(b.seen))):
            novel = p.seen[i] & ~b.seen[i]
            if novel:
                values[i] = [v for v in range(256) if novel >> v & 1]
        if p.dlcs - b.dlcs:
            out.append(
                DiffEntry(cid, ext, "dlc_change", 20.0, detail=f"DLC {sorted(p.dlcs - b.dlcs)} not seen in baseline")
            )
        # Values that extend the baseline range contiguously (60 -> 61 -> 62, or a counter running past its earlier maximum)
        # are drift, not an event. Event bits jump to values far from anything seen before.
        drift = bool(values) and all(_extends(vs, _lo(b.seen[i]), _hi(b.seen[i])) for i, vs in values.items())
        if bits:
            # few precise bits that were rock stable before are the strongest evidence
            quiet = 1.0 / (
                1.0 + bin(b.varying_bits).count("1") / 4.0
            )  # ids that were silent before the action rank first
            out.append(
                DiffEntry(
                    cid,
                    ext,
                    "new_bits",
                    (50.0 / len(bits) + 10) * quiet * (0.15 if drift else 1.0),
                    bits,
                    values,
                    f"{len(bits)} bit(s) stable in baseline changed during action"
                    + (" (looks like slow drift)" if drift else ""),
                )
            )
        elif values:
            n = sum(len(v) for v in values.values())
            out.append(
                DiffEntry(cid, ext, "new_values", 5.0 / n, [], values, f"{n} byte value(s) never seen in baseline")
            )
    for key, p in base.items():
        if key not in act:
            out.append(
                DiffEntry(
                    key[0],
                    key[1],
                    "missing_id",
                    1.0,
                    detail=f"present in baseline ({p.count} frames), absent during action",
                )
            )
    out.sort(key=lambda e: -e.score)
    return out
