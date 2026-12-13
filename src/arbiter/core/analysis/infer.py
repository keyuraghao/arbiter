"""Field inference for one identifier: constants, counters, checksums, flags, enums and analog signals.

The point is to turn the manual work in Chapter 5 (watch which bytes change, guess what they mean) into ranked, testable hypotheses that can be exported as a DBC.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import asdict, dataclass

from ..checksums import MODELS
from ..dbc import Database, Message, Signal
from ..frame import Frame

# (mask, shift, modulus) bit windows tested for counters inside each byte
COUNTER_WINDOWS = [
    (0xFF, 0, 256),
    (0x0F, 0, 16),
    (0xF0, 4, 16),
    (0x03, 0, 4),
    (0x0C, 2, 4),
    (0x30, 4, 4),
    (0xC0, 6, 4),
    (0x07, 0, 8),
    (0xE0, 5, 8),
]


@dataclass
class FieldGuess:
    kind: str  # constant, counter, checksum, flag, enum, signal
    byte: int
    start_bit: int  # Intel numbering, LSB of byte 0 = 0 (for big-endian signals: LSB position of the value)
    length: int
    big_endian: bool = False
    confidence: float = 0.0
    detail: str = ""
    minimum: float = 0.0
    maximum: float = 0.0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Inference:
    can_id: int
    extended: bool
    frames: int
    length: int
    fields: list[FieldGuess]

    def to_dict(self) -> dict:
        return {
            "id": f"0x{self.can_id:X}",
            "extended": self.extended,
            "frames": self.frames,
            "length": self.length,
            "fields": [f.to_dict() for f in self.fields],
        }


def _counter(values: list[int], modulus: int, min_ratio: float) -> float:
    if len(values) < 8 or len(set(values)) < min(4, modulus):
        return 0.0
    steps = [(b - a) % modulus for a, b in zip(values, values[1:], strict=False)]
    ones = sum(1 for s in steps if s == 1)
    ratio = ones / len(steps)
    return ratio if ratio >= min_ratio else 0.0


def _smoothness(values: list[int]) -> float:
    """1.0 when consecutive values move by small steps relative to their range, ~0 for noise."""
    lo, hi = min(values), max(values)
    span = hi - lo
    if span == 0 or len(values) < 4:
        return 0.0
    small = sum(1 for a, b in zip(values, values[1:], strict=False) if abs(b - a) <= max(1, span * 0.05))
    return small / (len(values) - 1)


def infer(
    frames: Iterable[Frame], counter_min_ratio: float = 0.9, checksum_min_ratio: float = 0.97
) -> Inference | None:
    rows = [f for f in frames if not f.error and not f.remote and f.data]
    if not rows:
        return None
    first = rows[0]
    length = min(len(f.data) for f in rows)
    payloads = [f.data[:length] for f in rows]
    guesses: list[FieldGuess] = []
    claimed: set[int] = set()  # bytes fully explained
    claimed_bits: set[int] = set()

    # constants
    for i in range(length):
        seen = {p[i] for p in payloads}
        if len(seen) == 1:
            guesses.append(
                FieldGuess("constant", i, 8 * i, 8, confidence=1.0, detail=f"always 0x{next(iter(seen)):02X}")
            )
            claimed.add(i)

    # checksums: every unexplained byte against every model over the other bytes. XOR-type models are symmetric
    # (if b5 = xor(b0..b4) then b0 = xor(b1..b5) too), so each model keeps one position, preferring the last byte.
    if len(payloads) >= 8:
        by_model: dict[str, tuple[int, float]] = {}
        for j in range(length):
            if j in claimed or len({p[j] for p in payloads}) < 3 or any(8 * j + b in claimed_bits for b in range(8)):
                continue
            for name, fn in MODELS.items():
                ok = sum(1 for p in payloads if fn(p[:j] + p[j + 1 :], first.arbitration_id) == p[j])
                ratio = ok / len(payloads)
                if ratio >= checksum_min_ratio and (name not in by_model or j > by_model[name][0]):
                    by_model[name] = (j, ratio)
        used: set[int] = set()
        for name, (j, ratio) in sorted(by_model.items(), key=lambda kv: (-kv[1][0], -kv[1][1])):
            if j in used:
                continue
            used.add(j)
            guesses.append(
                FieldGuess("checksum", j, 8 * j, 8, confidence=round(ratio, 4), detail=f"{name} of the other bytes")
            )
            claimed.add(j)
            break  # one checksum per message is the norm; a second match is the same relation seen from another byte

    # counters
    for i in range(length):
        if i in claimed:
            continue
        col = [p[i] for p in payloads]
        best: tuple[float, int, int, int] | None = None
        for mask, shift, modulus in COUNTER_WINDOWS:
            bits = {8 * i + b for b in range(8) if mask >> b & 1}
            if bits & claimed_bits:
                continue
            score = _counter([(v & mask) >> shift for v in col], modulus, counter_min_ratio)
            if score and (best is None or score > best[0]):
                best = (score, mask, shift, modulus)
        if best is not None:
            score, mask, shift, modulus = best
            bits = {8 * i + b for b in range(8) if mask >> b & 1}
            nbits = len(bits)
            guesses.append(
                FieldGuess(
                    "counter",
                    i,
                    8 * i + shift,
                    nbits,
                    confidence=round(score, 4),
                    detail=f"rolling counter modulo {modulus}"
                    + ("" if nbits == 8 else f" in bits {shift}-{shift + nbits - 1}"),
                )
            )
            claimed_bits |= bits
            if nbits == 8:
                claimed.add(i)

    # signals: 16-bit windows first, then single bytes, then individual flag bits
    i = 0
    while i < length:
        if i in claimed:
            i += 1
            continue
        col = [p[i] for p in payloads]
        if i + 1 < length and i + 1 not in claimed and not any(8 * i + b in claimed_bits for b in range(16)):
            be = [p[i] << 8 | p[i + 1] for p in payloads]
            le = [p[i + 1] << 8 | p[i] for p in payloads]
            sb, sl = _smoothness(be), _smoothness(le)
            n_distinct = len(set(be))
            if max(sb, sl) >= 0.85 and n_distinct > 64 and len({p[i] for p in payloads}) > 1:
                big = sb >= sl
                vals = be if big else le
                guesses.append(
                    FieldGuess(
                        "signal",
                        i,
                        8 * (i + 1) if big else 8 * i,
                        16,
                        big_endian=big,
                        confidence=round(max(sb, sl), 3),
                        detail=f"16-bit {'big' if big else 'little'}-endian, {n_distinct} distinct values, smooth",
                        minimum=min(vals),
                        maximum=max(vals),
                    )
                )
                claimed |= {i, i + 1}
                i += 2
                continue
        distinct = sorted(set(col))
        free_bits = [b for b in range(8) if 8 * i + b not in claimed_bits]
        changing = [b for b in free_bits if len({(v >> b) & 1 for v in col}) > 1]
        if (len(distinct) > 16 and _smoothness(col) >= 0.8) or (len(distinct) >= 5 and _smoothness(col) >= 0.95):
            guesses.append(
                FieldGuess(
                    "signal",
                    i,
                    8 * i,
                    8,
                    confidence=round(_smoothness(col), 3),
                    detail=f"8-bit value, {len(distinct)} distinct, smooth",
                    minimum=min(col),
                    maximum=max(col),
                )
            )
        elif changing and len(distinct) <= 16:
            if all(len({(v >> b) & 1 for v in col}) <= 2 for b in changing) and len(changing) <= 4:
                for b in changing:
                    ones = sum((v >> b) & 1 for v in col)
                    guesses.append(
                        FieldGuess(
                            "flag",
                            i,
                            8 * i + b,
                            1,
                            confidence=1.0,
                            detail=f"bit {b} set in {100 * ones / len(col):.{1 if 0 < 100 * ones / len(col) < 1 else 0}f}% of frames",
                        )
                    )
            else:
                guesses.append(
                    FieldGuess(
                        "enum", i, 8 * i, 8, confidence=0.6, detail="values " + " ".join(f"{v:02X}" for v in distinct)
                    )
                )
        elif changing:
            guesses.append(
                FieldGuess(
                    "signal", i, 8 * i, 8, confidence=0.3, detail=f"8-bit value, {len(distinct)} distinct, noisy"
                )
            )
        i += 1
    guesses.sort(key=lambda g: (g.start_bit if not g.big_endian else g.byte * 8, g.kind))
    return Inference(first.arbitration_id, first.extended, len(rows), length, guesses)


def infer_all(frames: Iterable[Frame], **kw) -> list[Inference]:
    groups: dict[tuple[int, bool], list[Frame]] = {}
    for f in frames:
        if not f.error:
            groups.setdefault((f.arbitration_id, f.extended), []).append(f)
    out = []
    for (_cid, _ext), fr in sorted(groups.items()):
        r = infer(fr, **kw)
        if r is not None:
            out.append(r)
    return out


def to_database(
    results: Iterable[Inference], kinds: tuple[str, ...] = ("counter", "checksum", "flag", "enum", "signal")
) -> Database:
    """Turn inferences into a DBC skeleton you can rename and refine."""
    db = Database()
    for r in results:
        name = f"MSG_{r.can_id:X}"
        msg = Message(r.can_id, name, max(1, r.length), r.extended, comment="inferred by Arbiter")
        for g in r.fields:
            if g.kind not in kinds:
                continue
            if g.big_endian:
                # DBC Motorola start bit = MSB position in sawtooth numbering
                start = g.byte * 8 + 7
            else:
                start = g.start_bit
            sig = Signal(
                f"{g.kind}_{g.byte}_{g.start_bit}", start, g.length, little_endian=not g.big_endian, comment=g.detail
            )
            sig.maximum = float((1 << g.length) - 1)
            msg.signals.append(sig)
        if msg.signals:
            db.add(msg)
    return db
