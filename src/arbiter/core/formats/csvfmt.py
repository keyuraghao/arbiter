"""CSV logs: Arbiter's own columns, SavvyCAN/GVRET exports and the HCRL car-hacking research datasets (with attack labels)."""

from __future__ import annotations

import csv
import re
from collections.abc import Iterable, Iterator
from pathlib import Path

from ..frame import Frame

HEADER = ["timestamp", "channel", "id", "extended", "remote", "fd", "direction", "dlc", "data", "label"]
HCRL_TEXT_RE = re.compile(
    r"Timestamp:\s*(?P<ts>[0-9.]+)\s+ID:\s*(?P<id>[0-9A-Fa-f]+)\s+\S+\s+DLC:\s*(?P<dlc>\d+)\s*(?P<data>(?:[0-9A-Fa-f]{2}\s*)*)"
)


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "x", "ext")


def read(path: str | Path) -> Iterator[Frame]:
    try:
        yield from _read(path)
    except csv.Error as exc:  # Python 3.10 rejects NUL bytes; any malformed CSV is a ValueError to callers
        raise ValueError(f"malformed CSV: {exc}") from exc


def _read(path: str | Path) -> Iterator[Frame]:
    with Path(path).open("r", encoding="utf-8", errors="replace", newline="") as fh:
        sample = fh.readline()
        fh.seek(0)
        cols = [c.strip().lower() for c in sample.split(",")]
        if "timestamp" in cols and "data" in cols:
            for raw_row in csv.DictReader(fh):
                row = {k.strip().lower(): (v or "") for k, v in raw_row.items() if k}
                data = bytes.fromhex(row.get("data", "").replace(" ", ""))
                yield Frame(
                    float(row["timestamp"]),
                    int(row["id"], 16),
                    data,
                    extended=_truthy(row.get("extended", "")),
                    remote=_truthy(row.get("remote", "")),
                    fd=_truthy(row.get("fd", "")),
                    channel=row.get("channel", ""),
                    tx=row.get("direction", "").lower() == "tx",
                    label=row.get("label", ""),
                )
            return
        if (cols and cols[0].replace(" ", "") in ("timestamp", "time stamp", "timestamp(us)")) or "len" in cols:
            # SavvyCAN GVRET: Time Stamp,ID,Extended,Dir,Bus,LEN,D1..D8 (timestamp in microseconds)
            reader = csv.reader(fh)
            next(reader)
            for rec in reader:
                if len(rec) < 6:
                    continue
                length = int(rec[5])
                data = bytes(int(x, 16) for x in rec[6 : 6 + length])
                yield Frame(
                    int(rec[0]) / 1e6,
                    int(rec[1], 16),
                    data,
                    extended=_truthy(rec[2]),
                    tx=rec[3].strip().lower() == "tx",
                    channel=f"can{rec[4].strip()}",
                )
            return
        # HCRL car-hacking dataset: 1478198376.389427,0316,8,05,21,68,09,21,21,00,6f,R
        for cells in csv.reader(fh):
            if len(cells) < 3:
                continue
            try:
                ts = float(cells[0])
                can_id = int(cells[1], 16)
                dlc = int(cells[2])
            except ValueError:
                continue
            data = bytes(int(x, 16) for x in cells[3 : 3 + dlc])
            label = cells[3 + dlc].strip() if len(cells) > 3 + dlc else ""
            yield Frame(ts, can_id, data, label=label)


def read_hcrl_text(path: str | Path) -> Iterator[Frame]:
    """HCRL attack-free text logs: `Timestamp: 1479121434.850202  ID: 0350  000  DLC: 8  05 28 84 66 6d 00 00 a2`."""
    with Path(path).open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = HCRL_TEXT_RE.search(line)
            if m:
                data = bytes.fromhex(m.group("data").replace(" ", ""))[: int(m.group("dlc"))]
                yield Frame(float(m.group("ts")), int(m.group("id"), 16), data, label="R")


def write(path: str | Path, frames: Iterable[Frame]) -> int:
    count = 0
    with Path(path).open("w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(HEADER)
        for f in frames:
            writer.writerow(
                [
                    f"{f.timestamp:.6f}",
                    f.channel,
                    f.id_str(),
                    int(f.extended),
                    int(f.remote),
                    int(f.fd),
                    "tx" if f.tx else "rx",
                    f.dlc,
                    f.data.hex(),
                    f.label,
                ]
            )
            count += 1
    return count
