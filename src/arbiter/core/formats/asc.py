"""Vector ASCII (.asc) logs, the format can-utils converts with asc2log and log2asc."""

from __future__ import annotations

import re
import time
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..frame import Frame

# 0.002367 1 390x Rx d 8 17 00 14 00 C0 00 08 00
CLASSIC_RE = re.compile(
    r"^(?P<ts>\d+\.\d+)\s+(?P<ch>\d+)\s+(?P<id>[0-9A-Fa-f]+)(?P<x>x?)\s+(?P<dir>Rx|Tx)\s+(?P<kind>[dr])\s*(?P<dlc>[0-9A-Fa-f]+)?\s*(?P<data>(?:[0-9A-Fa-f]{2}\s*)*)",
    re.I,
)
# 0.000000 CANFD 1 Rx 123 1 0 d 12 aa bb ...  (parsed by _parse_fd)
_FD_UNUSED = re.compile(
    r"^(?P<ts>\d+\.\d+)\s+CANFD\s+(?P<ch>\d+)\s+(?P<dir>Rx|Tx)\s+(?P<id>[0-9A-Fa-f]+)(?P<x>x?)\s+(?:\S+\s+)?(?P<brs>[01])\s+(?P<esi>[01])\s+(?P<dlc>[0-9A-Fa-f])\s+(?P<len>\d+)\s*(?P<data>(?:[0-9A-Fa-f]{2}\s*)*)",
    re.I,
)
ERR_RE = re.compile(r"^(?P<ts>\d+\.\d+)\s+(?P<ch>\d+)\s+ErrorFrame", re.I)


def _parse_fd(line: str) -> Frame | None:
    """`<t> CANFD <ch> <Rx|Tx> <id>[x] [symbolic name] <brs> <esi> <dlc> <len> <data...> [trailing fields]`, read by tokens."""
    tok = line.split()
    if len(tok) < 9 or tok[1].upper() != "CANFD":
        return None
    try:
        ts, ch, direction, ident = float(tok[0]), int(tok[2]), tok[3].lower(), tok[4]
        rest = tok[5:]
        # an optional symbolic name sits before the brs/esi flags; flags are single 0/1 digits followed by a hex dlc and a length
        for skip in (0, 1):
            r = rest[skip:]
            if len(r) >= 4 and r[0] in "01" and r[1] in "01" and len(r[2]) == 1:
                n = int(r[3])
                data = r[4 : 4 + n]
                if n <= 64 and len(data) == n and all(len(b) == 2 for b in data):
                    ext = ident.lower().endswith("x")
                    return Frame(
                        ts,
                        int(ident.rstrip("xX"), 16),
                        bytes(int(b, 16) for b in data),
                        extended=ext,
                        fd=True,
                        brs=r[0] == "1",
                        esi=r[1] == "1",
                        channel=f"can{ch - 1}",
                        tx=direction == "tx",
                    )
    except ValueError:
        return None
    return None


def read(path: str | Path) -> Iterator[Frame]:
    with Path(path).open("r", encoding="latin-1") as fh:
        for raw in fh:
            line = raw.strip()
            fd = _parse_fd(line)
            if fd is not None:
                yield fd
                continue
            m = ERR_RE.match(line)
            if m:
                yield Frame(float(m.group("ts")), 0, b"\x00" * 8, error=True, channel=f"can{int(m.group('ch')) - 1}")
                continue
            m = CLASSIC_RE.match(line)
            if m:
                ch = f"can{int(m.group('ch')) - 1}"
                remote = m.group("kind").lower() == "r"
                dlc = int(m.group("dlc") or "0", 16)
                data = b"" if remote else bytes.fromhex(m.group("data").replace(" ", ""))[:dlc]
                yield Frame(
                    float(m.group("ts")),
                    int(m.group("id"), 16),
                    data,
                    extended=bool(m.group("x")),
                    remote=remote,
                    dlc=dlc,
                    channel=ch,
                    tx=m.group("dir").lower() == "tx",
                )


def write(path: str | Path, frames: Iterable[Frame]) -> int:
    frames = list(frames)
    base = frames[0].timestamp if frames else 0.0
    channels: dict[str, int] = {}
    stamp = time.strftime("%a %b %d %I:%M:%S %p %Y", time.localtime(base or time.time()))
    with Path(path).open("w", encoding="latin-1") as fh:
        fh.write(f"date {stamp}\nbase hex  timestamps absolute\ninternal events logged\nBegin Triggerblock {stamp}\n")
        fh.write("   0.000000 Start of measurement\n")
        for f in frames:
            ch = channels.setdefault(f.channel or "can0", len(channels) + 1)
            ts = f.timestamp - base
            ident = f"{f.arbitration_id:X}" + ("x" if f.extended else "")
            direction = "Tx" if f.tx else "Rx"
            if f.error:
                fh.write(f"{ts:11.6f} {ch}  ErrorFrame\n")
            elif f.fd:
                fh.write(
                    f"{ts:11.6f} CANFD {ch:3d} {direction} {ident:>8} {int(f.brs)} {int(f.esi)} {f.dlc:x} {len(f.data):2d} {f.data_hex()}\n"
                )
            elif f.remote:
                fh.write(f"{ts:11.6f} {ch}  {ident:<15} {direction}   r {f.dlc:x}\n")
            else:
                fh.write(f"{ts:11.6f} {ch}  {ident:<15} {direction}   d {len(f.data)} {f.data_hex()}\n")
        fh.write("End TriggerBlock\n")
    return len(frames)
