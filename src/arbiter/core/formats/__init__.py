"""Capture file formats. `load` sniffs the format; `save` picks it from the extension."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from pathlib import Path

from ..frame import Frame
from . import asc, candump, csvfmt, pcap

READERS = {
    "candump": candump.read,
    "asc": asc.read,
    "csv": csvfmt.read,
    "hcrl": csvfmt.read_hcrl_text,
    "pcap": pcap.read,
}

WRITERS = {
    ".log": candump.write,
    ".candump": candump.write,
    ".txt": candump.write,
    ".asc": asc.write,
    ".csv": csvfmt.write,
    ".pcap": pcap.write_pcap,
    ".pcapng": pcap.write_pcapng,
}

SAVE_EXTENSIONS = tuple(WRITERS)


def detect(path: str | Path) -> str:
    """Name the format of a capture file by content, falling back to the extension."""
    p = Path(path)
    with p.open("rb") as fh:
        head = fh.read(4096)
    if head[:4] in (
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ):
        return "pcap"
    if head[:4] == b"LOGG":
        return "blf"
    text = head.decode("latin-1", "replace")
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if any(ln.startswith("Timestamp:") and "ID:" in ln for ln in lines[:5]):
        return "hcrl"
    lowered = text.lower()
    if lowered.startswith("date ") or "base hex" in lowered or "begin triggerblock" in lowered:
        return "asc"
    first = lines[0] if lines else ""
    if first.startswith("(") or "#" in first or candump.PLAIN_RE.match(first):
        return "candump"
    if first.count(",") >= 3:
        return "csv"
    suffix = p.suffix.lower()
    return {".asc": "asc", ".csv": "csv", ".trc": "trc", ".blf": "blf", ".mf4": "mf4"}.get(suffix, "candump")


def load(path: str | Path) -> Iterator[Frame]:
    """Yield the frames of any supported capture. BLF, TRC and MF4 need python-can (the `hw` extra)."""
    kind = detect(path)
    if kind in READERS:
        yield from READERS[kind](path)
        return
    try:
        import can
    except ImportError as exc:  # pragma: no cover - depends on extras
        raise ValueError(f"{kind.upper()} files need python-can: pip install 'arbiter-can[hw]'") from exc
    for msg in can.LogReader(str(path)):  # pragma: no cover - depends on extras
        yield Frame(
            msg.timestamp,
            msg.arbitration_id,
            bytes(msg.data),
            extended=msg.is_extended_id,
            remote=msg.is_remote_frame,
            error=msg.is_error_frame,
            fd=msg.is_fd,
            brs=msg.bitrate_switch,
            esi=msg.error_state_indicator,
            channel=str(msg.channel or ""),
            tx=not msg.is_rx,
        )


def save(path: str | Path, frames: Iterable[Frame]) -> int:
    """Write frames in the format named by the extension. Returns the number written."""
    suffix = Path(path).suffix.lower()
    if suffix not in WRITERS:
        raise ValueError(f"cannot save {suffix or 'files without extension'}; use one of {', '.join(SAVE_EXTENSIONS)}")
    return WRITERS[suffix](path, frames)
