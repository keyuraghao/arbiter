"""Exact on-wire frame length (with CRC and bit stuffing) and bus load.

canbusload estimates stuffing; here the real bit stream is built (SOF through CRC, CRC-15 computed) and stuffed bit by bit, so the load figure is exact for classic CAN. CAN FD uses the ISO 11898-1 fixed-stuff-bit model with the data phase at the data bit rate.
"""

from __future__ import annotations

from collections import deque

from ..frame import Frame

_CRC15_POLY = 0x4599


def _crc15(bits: str) -> int:
    crc = 0
    for ch in bits:
        nxt = (ch == "1") ^ ((crc >> 14) & 1)
        crc = (crc << 1) & 0x7FFF
        if nxt:
            crc ^= _CRC15_POLY
    return crc


def _stuffed_len(bits: str) -> int:
    """Length after inserting a complementary bit after every run of five equal bits (stuff bits start new runs)."""
    count, run, last = 0, 0, ""
    for b in bits:
        count += 1
        if b == last:
            run += 1
        else:
            run, last = 1, b
        if run == 5:
            count += 1
            last, run = ("0" if b == "1" else "1"), 1
    return count


_CACHE: dict[tuple[int, bool, bool, int, bytes], int] = {}


def classic_frame_bits(frame: Frame) -> int:
    """Bits on the wire for a classic CAN frame including stuffing, delimiters, ACK, EOF and the 3-bit intermission."""
    dlc = frame.dlc if frame.remote else len(frame.data)
    data = b"" if frame.remote else frame.data
    key = (frame.arbitration_id, frame.extended, frame.remote, dlc, data)
    hit = _CACHE.get(key)
    if hit is not None:
        return hit
    rtr = "1" if frame.remote else "0"
    if frame.extended:
        cid = frame.arbitration_id & 0x1FFFFFFF
        head = f"0{cid >> 18:011b}11{cid & 0x3FFFF:018b}{rtr}00{min(dlc, 15):04b}"
    else:
        head = f"0{frame.arbitration_id & 0x7FF:011b}{rtr}00{min(dlc, 15):04b}"
    body = head + "".join(f"{b:08b}" for b in data)
    total = _stuffed_len(body + f"{_crc15(body):015b}") + 1 + 2 + 7 + 3  # CRC delimiter, ACK slot+delimiter, EOF, IFS
    if len(_CACHE) > 65536:
        _CACHE.clear()
    _CACHE[key] = total
    return total


def fd_frame_time(frame: Frame, nominal: int, data_rate: int) -> float:
    n = len(frame.data)
    arb = (1 + 11 + (20 if frame.extended else 0) + 4) * 1.2  # arbitration phase, ~20% dynamic stuffing
    crc_bits = 17 if n <= 16 else 21
    fixed_stuff = (crc_bits + 4) // 4 + 1
    data_phase = 1 + 4 + 8 * n + 4 + crc_bits + fixed_stuff + 0.2 * 8 * n  # ESI, DLC, data, stuff count, CRC
    tail = 2 + 7 + 3
    rate = data_rate if frame.brs else nominal
    return (arb + tail) / nominal + data_phase / rate


def frame_time(frame: Frame, bitrate: int, data_bitrate: int = 2000000) -> float:
    if frame.error:
        return 20 / bitrate  # error flag + delimiter
    if frame.fd:
        return fd_frame_time(frame, bitrate, data_bitrate)
    return classic_frame_bits(frame) / bitrate


class BusLoadMeter:
    """Sliding-window bus load in percent."""

    def __init__(self, bitrate: int = 500000, data_bitrate: int = 2000000, window: float = 1.0) -> None:
        self.bitrate, self.data_bitrate, self.window = bitrate, data_bitrate, window
        self._events: deque[tuple[float, float]] = deque()
        self._busy = 0.0
        self.peak = 0.0

    def add(self, frame: Frame) -> None:
        t = frame_time(frame, self.bitrate, self.data_bitrate)
        self._events.append((frame.timestamp, t))
        self._busy += t
        cutoff = frame.timestamp - self.window
        while self._events and self._events[0][0] < cutoff:
            self._busy -= self._events.popleft()[1]
        self.peak = max(self.peak, self.load())

    def load(self) -> float:
        return max(0.0, min(100.0, 100.0 * self._busy / self.window))


def load_series(
    frames: list[Frame], bitrate: int, data_bitrate: int = 2000000, bucket: float = 0.1
) -> list[tuple[float, float]]:
    """(time, percent) per bucket, for the I/O graph."""
    if not frames:
        return []
    t0 = frames[0].timestamp
    buckets: dict[int, float] = {}
    for f in frames:
        k = int((f.timestamp - t0) / bucket)
        buckets[k] = buckets.get(k, 0.0) + frame_time(f, bitrate, data_bitrate)
    last = max(buckets)
    return [(k * bucket, min(100.0, 100.0 * buckets.get(k, 0.0) / bucket)) for k in range(last + 1)]
