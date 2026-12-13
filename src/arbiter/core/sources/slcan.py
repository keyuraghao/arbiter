"""LAWICEL / SLCAN serial adapters (CANtact, CANable, CANUSB, Arduino shields, reflashed ELM327). Works on every OS via pyserial.

Opens in listen-only mode (`L`) by default, so the adapter never acknowledges or disturbs traffic while sniffing. Transmitting (replay) requires opening in normal mode (`O`).
"""

from __future__ import annotations

import time
from typing import Any

from ..frame import FD_LENGTHS, Frame, len_to_dlc
from .base import Source, SourceError

BITRATES = {
    10000: "S0",
    20000: "S1",
    50000: "S2",
    100000: "S3",
    125000: "S4",
    250000: "S5",
    500000: "S6",
    800000: "S7",
    1000000: "S8",
}


def parse_line(line: str, now: float, channel: str = "slcan") -> Frame | None:
    """Parse one SLCAN frame line (without the trailing CR). Returns None for status replies or garbage."""
    if not line:
        return None
    kind = line[0]
    try:
        if kind in "tr":
            idlen, ext = 3, False
        elif kind in "TR":
            idlen, ext = 8, True
        elif kind in "dbDB":
            idlen, ext = (3, False) if kind in "db" else (8, True)
        else:
            return None
        can_id = int(line[1 : 1 + idlen], 16)
        dlc = int(line[1 + idlen], 16)
        body = line[2 + idlen :]
        if kind in "rR":
            return Frame(now, can_id, b"", extended=ext, remote=True, dlc=min(dlc, 8), channel=channel)
        fd = kind in "dbDB"
        n = FD_LENGTHS[dlc] if fd else dlc
        if not fd and n > 8:
            return None
        data = bytes.fromhex(body[: 2 * n])
        if len(data) != n:
            return None
        return Frame(now, can_id, data, extended=ext, fd=fd, brs=kind in "bB", channel=channel)
    except (ValueError, IndexError):
        return None


def format_frame(frame: Frame) -> str:
    if frame.fd:
        kind = ("b" if frame.brs else "d") if not frame.extended else ("B" if frame.brs else "D")
        dlc = len_to_dlc(len(frame.data))
        data = frame.data.ljust(FD_LENGTHS[dlc], b"\x00")
    elif frame.remote:
        kind, dlc, data = ("R" if frame.extended else "r"), frame.dlc, b""
    else:
        kind, dlc, data = ("T" if frame.extended else "t"), len(frame.data), frame.data
    ident = f"{frame.arbitration_id:08X}" if frame.extended else f"{frame.arbitration_id:03X}"
    return f"{kind}{ident}{dlc:X}{data.hex().upper()}\r"


class SlcanSource(Source):
    kind = "slcan"

    def __init__(
        self, uri: str, port: str, bitrate: int = 500000, serial_baud: int = 115200, listen_only: bool = True
    ) -> None:
        super().__init__(uri)
        if bitrate not in BITRATES:
            raise SourceError(f"SLCAN supports bit rates {', '.join(str(b) for b in BITRATES)}")
        self.port, self.bitrate, self.serial_baud, self.listen_only = port, bitrate, serial_baud, listen_only
        self.channel = "slcan:" + port.rsplit("/", 1)[-1]
        self.can_send = not listen_only
        self.ser: Any = None
        self._buf = bytearray()

    def open(self) -> None:
        try:
            import serial
        except ImportError as exc:
            raise SourceError("serial adapters need pyserial: pip install 'arbiter-can[serial]'") from exc
        try:
            self.ser = serial.Serial(self.port, self.serial_baud, timeout=0)
        except (OSError, serial.SerialException) as exc:
            raise SourceError(f"cannot open {self.port}: {exc}") from exc
        for cmd in ("C", "C", BITRATES[self.bitrate], "Z0", "L" if self.listen_only else "O"):
            self.ser.write((cmd + "\r").encode())
            time.sleep(0.02)
        self.ser.reset_input_buffer()

    def read(self, timeout: float) -> list[Frame]:
        if self.ser is None:
            raise SourceError("source is not open")
        deadline = time.monotonic() + timeout
        frames: list[Frame] = []
        while True:
            try:
                chunk = self.ser.read(self.ser.in_waiting or 1)
            except Exception as exc:  # pyserial raises several unrelated types on unplug
                raise SourceError(f"{self.port}: {exc} (adapter unplugged?)") from exc
            if chunk:
                self._buf += chunk
                frames.extend(self._drain())
            if frames or time.monotonic() >= deadline:
                return frames
            time.sleep(0.001)

    def _drain(self) -> list[Frame]:
        out: list[Frame] = []
        now = time.time()
        while True:
            cut = min((i for i in (self._buf.find(b"\r"), self._buf.find(b"\a")) if i >= 0), default=-1)
            if cut < 0:
                if len(self._buf) > 4096:  # runaway garbage without terminators
                    self._buf.clear()
                return out
            line = self._buf[:cut].decode("ascii", "replace")
            del self._buf[: cut + 1]
            f = parse_line(line, now, self.channel)
            if f is not None:
                out.append(f)

    def send(self, frame: Frame) -> None:
        if self.listen_only:
            raise SourceError("adapter is open in listen-only mode; reopen with ?mode=normal to replay")
        if self.ser is None:
            raise SourceError("source is not open")
        self.ser.write(format_frame(frame).encode())

    def close(self) -> None:
        if self.ser is not None:
            try:
                self.ser.write(b"C\r")
                self.ser.close()
            except Exception:
                pass
            self.ser = None


def list_ports() -> list[dict]:
    try:
        from serial.tools import list_ports as lp
    except ImportError:
        return []
    out = []
    for p in lp.comports():
        # Skip legacy on-board UARTs (ttyS*) that are never CAN adapters; keep USB serial and every Windows/macOS port.
        if p.vid is None and ("ttyS" in p.device or p.hwid in ("n/a", "")):
            continue
        out.append(
            {
                "uri": f"slcan:{p.device}",
                "name": p.device,
                "state": p.description or "",
                "virtual": False,
                "kind": "slcan",
            }
        )
    return out
