"""The CAN frame model shared by every source, format, dissector and surface."""

from __future__ import annotations

from dataclasses import dataclass

CAN_EFF_MASK = 0x1FFFFFFF
CAN_SFF_MASK = 0x7FF

# CAN FD maps a 4-bit DLC onto these payload lengths.
FD_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)


def len_to_dlc(length: int) -> int:
    """Smallest DLC code whose payload holds `length` bytes."""
    for dlc, size in enumerate(FD_LENGTHS):
        if size >= length:
            return dlc
    raise ValueError(f"payload of {length} bytes exceeds CAN FD maximum of 64")


def dlc_to_len(dlc: int, fd: bool) -> int:
    if fd:
        return FD_LENGTHS[dlc & 0xF]
    return min(dlc, 8)


@dataclass(slots=True)
class Frame:
    """One frame as seen on the wire.

    `timestamp` is seconds since the epoch (or since capture start for files without absolute time). `data` holds the payload; for a remote frame it is empty and `dlc` carries the requested length. `label` carries ground truth from labelled datasets (for example "T" for injected frames in the HCRL car-hacking set) and is never set by live capture.
    """

    timestamp: float
    arbitration_id: int
    data: bytes = b""
    extended: bool = False
    remote: bool = False
    error: bool = False
    fd: bool = False
    brs: bool = False
    esi: bool = False
    channel: str = ""
    tx: bool = False
    dlc: int = -1
    label: str = ""
    meta: dict | None = None  # rarely used (notes); None avoids a dict per frame

    def __post_init__(self) -> None:
        if self.dlc < 0:
            self.dlc = len_to_dlc(len(self.data)) if self.fd else len(self.data)
        if not self.extended and self.arbitration_id > CAN_SFF_MASK and not self.error:
            self.extended = True

    def note(self) -> str:
        return str(self.meta.get("note", "")) if self.meta else ""

    def set_note(self, note: str) -> None:
        if note:
            if self.meta is None:
                self.meta = {}
            self.meta["note"] = note
        elif self.meta:
            self.meta.pop("note", None)

    @property
    def length(self) -> int:
        return len(self.data)

    def id_str(self) -> str:
        return f"{self.arbitration_id:08X}" if self.extended else f"{self.arbitration_id:03X}"

    def data_hex(self, sep: str = " ") -> str:
        return sep.join(f"{b:02X}" for b in self.data)

    def candump(self) -> str:
        """The compact `ID#DATA` form used by candump -L and cansend."""
        ident = self.id_str()
        if self.remote:
            return f"{ident}#R" + (str(self.dlc) if self.dlc else "")
        if self.fd:
            flags = (1 if self.brs else 0) | (2 if self.esi else 0)
            return f"{ident}##{flags:X}{self.data.hex().upper()}"
        return f"{ident}#{self.data.hex().upper()}"

    def kind(self) -> str:
        if self.error:
            return "ERR"
        if self.remote:
            return "RTR"
        if self.fd:
            return "FD"
        return "EXT" if self.extended else "STD"


def parse_compact(text: str, timestamp: float = 0.0, channel: str = "") -> Frame:
    """Parse cansend syntax: `123#DEADBEEF`, `1F334455#11`, `123#R`, `123##1AABB` (FD, flags nibble first)."""
    text = text.strip()
    if "#" not in text:
        raise ValueError(f"not a CAN frame (expected ID#DATA): {text!r}")
    ident, rest = text.split("#", 1)
    if not ident or len(ident) > 8:
        raise ValueError(f"bad arbitration id {ident!r}")
    can_id = int(ident, 16)
    extended = len(ident) > 3
    error = False
    if extended and can_id & 0x20000000:
        error = True
        can_id &= CAN_EFF_MASK
    if rest.startswith("#"):
        body = rest[1:]
        if not body:
            raise ValueError("CAN FD frame needs a flags nibble")
        flags = int(body[0], 16)
        data = bytes.fromhex(body[1:].replace(".", ""))
        if len(data) > 64:
            raise ValueError("CAN FD payload is at most 64 bytes")
        return Frame(
            timestamp,
            can_id,
            data,
            extended=extended,
            fd=True,
            brs=bool(flags & 1),
            esi=bool(flags & 2),
            channel=channel,
        )
    if rest[:1] in ("R", "r"):
        dlc = int(rest[1:], 16) if len(rest) > 1 else 0
        return Frame(timestamp, can_id, b"", extended=extended, remote=True, dlc=dlc, channel=channel)
    data = bytes.fromhex(rest.replace(".", ""))
    if len(data) > 8:
        raise ValueError("classic CAN payload is at most 8 bytes (use ## for CAN FD)")
    return Frame(timestamp, can_id, data, extended=extended, error=error, channel=channel)
