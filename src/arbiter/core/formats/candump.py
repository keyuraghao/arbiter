"""SocketCAN candump formats: the `-l` log file, `-L` compact lines and the human `[dlc]` listing."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..frame import Frame, parse_compact

LOG_RE = re.compile(r"^\((?P<ts>[0-9.\-: ]+)\)\s+(?P<ch>\S+)\s+(?P<frame>[0-9A-Fa-f]+##?\S*)(?:\s+(?P<dir>[RT]))?")
# "  vcan0  123   [4]  DE AD BE EF" with optional "(1442245115.027238)" or "(000.000123)" prefix
PLAIN_RE = re.compile(
    r"^(?:\((?P<ts>[0-9.]+)\)\s+)?(?P<ch>[A-Za-z][\w\-]*)\s+(?P<id>[0-9A-Fa-f]{3,8})\s+\[(?P<dlc>\d+)\]\s*(?P<data>(?:[0-9A-Fa-f]{2}\s*)*|remote request)"
)


def read(path: str | Path) -> Iterator[Frame]:
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        yield from parse_lines(fh)


def parse_lines(lines: Iterable[str]) -> Iterator[Frame]:
    synthetic = 0.0
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith(("#", "PLATFORM", "DESCRIPTION", "DEVICE_ALIAS")):
            continue
        m = LOG_RE.match(line)
        if m:
            ts = float(m.group("ts")) if m.group("ts").replace(".", "", 1).isdigit() else 0.0
            frame = parse_compact(m.group("frame"), ts, m.group("ch"))
            if m.group("dir") == "T":
                frame.tx = True
            yield frame
            continue
        m = PLAIN_RE.match(line)
        if m:
            if m.group("ts"):
                ts = float(m.group("ts"))
            else:
                synthetic += 0.001
                ts = synthetic
            ident = m.group("id")
            if m.group("data") == "remote request":
                yield Frame(
                    ts,
                    int(ident, 16),
                    b"",
                    extended=len(ident) > 3,
                    remote=True,
                    dlc=int(m.group("dlc")),
                    channel=m.group("ch"),
                )
            else:
                data = bytes.fromhex(m.group("data").replace(" ", ""))
                yield Frame(ts, int(ident, 16), data, extended=len(ident) > 3, channel=m.group("ch"))
            continue
        if "#" in line and " " not in line:
            synthetic += 0.001
            yield parse_compact(line, synthetic)


def format_line(frame: Frame) -> str:
    text = frame.candump()
    if frame.error:
        text = f"{frame.arbitration_id | 0x20000000:08X}#{frame.data.hex().upper()}"
    return f"({frame.timestamp:.6f}) {frame.channel or 'can0'} {text}" + (" T" if frame.tx else "")


def write(path: str | Path, frames: Iterable[Frame]) -> int:
    count = 0
    with Path(path).open("w", encoding="utf-8") as fh:
        for frame in frames:
            fh.write(format_line(frame) + "\n")
            count += 1
    return count
