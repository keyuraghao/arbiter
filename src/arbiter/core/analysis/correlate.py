"""Correlate raw byte windows against a reference series to find where a known quantity lives and how it is scaled.

Chapter 7's RPM hunt, automated: take the OBD-II PID 0x0C answers in the capture (or any DBC signal, or a CSV of time,value) and find the identifier and bytes whose raw value tracks it, with the linear factor and offset to turn into a DBC signal.
"""

from __future__ import annotations

import bisect
import math
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from ..frame import Frame


@dataclass
class Candidate:
    can_id: int
    extended: bool
    byte: int
    length: int  # bits
    big_endian: bool
    r: float
    factor: float
    offset: float
    samples: int

    def describe(self) -> str:
        order = "big-endian" if self.big_endian else "little-endian"
        return (
            f"0x{self.can_id:X} bytes {self.byte}-{self.byte + self.length // 8 - 1} ({self.length}-bit {order}): "
            f"value = raw x {self.factor:.6g} + {self.offset:.6g}  (r={self.r:.4f}, n={self.samples})"
        )

    def to_dict(self) -> dict:
        return {
            "id": f"0x{self.can_id:X}",
            "extended": self.extended,
            "byte": self.byte,
            "bits": self.length,
            "big_endian": self.big_endian,
            "r": round(self.r, 5),
            "factor": self.factor,
            "offset": self.offset,
            "samples": self.samples,
            "summary": self.describe(),
        }


def _pearson_fit(xs: Sequence[float], ys: Sequence[float]) -> tuple[float, float, float]:
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True))
    if sxx == 0 or syy == 0:
        return 0.0, 0.0, 0.0
    r = sxy / math.sqrt(sxx * syy)
    a = sxy / sxx
    return r, a, my - a * mx


def _windows(length: int) -> list[tuple[int, int, bool]]:
    out = []
    for i in range(length):
        out.append((i, 8, True))
        if i + 1 < length:
            out.append((i, 16, True))
            out.append((i, 16, False))
    return out


def correlate(
    frames: Iterable[Frame],
    reference: Sequence[tuple[float, float]],
    min_samples: int = 4,
    top: int = 10,
    exclude_ids: set[int] | None = None,
    include_diagnostic: bool = False,
) -> list[Candidate]:
    """Rank (id, byte window, endianness) by |Pearson r| between raw value and the reference sampled at the same time."""
    ref = sorted(reference)
    if len(ref) < min_samples:
        return []
    groups: dict[tuple[int, bool], list[Frame]] = {}
    for f in frames:
        if f.error or f.remote or not f.data or (exclude_ids and f.arbitration_id in exclude_ids):
            continue
        if not include_diagnostic and (
            f.arbitration_id == 0x7DF
            or 0x7E0 <= f.arbitration_id <= 0x7EF
            or (f.extended and (f.arbitration_id >> 16) & 0xFF in (0xDA, 0xDB))
        ):
            continue  # the reference itself usually comes from these
        groups.setdefault((f.arbitration_id, f.extended), []).append(f)
    out: list[Candidate] = []
    for (cid, ext), fr in groups.items():
        times = [f.timestamp for f in fr]
        length = min(len(f.data) for f in fr)
        # For each reference sample take the most recent frame of this id at or before that time.
        picks = []
        for t, v in ref:
            k = bisect.bisect_right(times, t) - 1
            if k >= 0 and t - times[k] < 2.0:
                picks.append((fr[k].data, v))
        if len(picks) < min_samples:
            continue
        ys = [v for _, v in picks]
        constant = {i for i in range(length) if len({d[i] for d, _ in picks}) == 1}
        for byte, bits, big in _windows(length):
            if bits == 16 and (byte in constant or byte + 1 in constant):
                continue
            n = bits // 8
            xs = [int.from_bytes(d[byte : byte + n], "big" if big else "little") for d, _ in picks]
            if len(set(xs)) < 3:
                continue
            r, a, b = _pearson_fit(xs, ys)
            if abs(r) >= 0.5:
                out.append(Candidate(cid, ext, byte, bits, big, r, a, b, len(picks)))
    out.sort(key=lambda c: (-round(abs(c.r), 4), c.length))
    # A 16-bit window and its high byte both correlate; keep the 16-bit one when it explains strictly more.
    seen: set[tuple[int, bool, int]] = set()
    pruned = []
    for c in out:
        key = (c.can_id, c.extended, c.byte)
        if key in seen:
            continue
        seen.add(key)
        pruned.append(c)
    return pruned[:top]


def nice_factor(factor: float) -> float:
    """Snap 0.2499 to 0.25 and 0.01003 to 0.01 when the fit is that close, for a readable DBC."""
    if factor == 0:
        return factor
    for denom in (1, 2, 4, 8, 10, 16, 20, 32, 64, 100, 128, 256, 1000, 1024):
        for num in (1, 2, 3, 5):
            cand = num / denom
            if abs(factor - cand) / cand < 0.01:
                return cand
            if abs(factor - num * denom) / (num * denom) < 0.01:
                return float(num * denom)
    return factor
