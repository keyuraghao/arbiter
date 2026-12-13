"""Checksum models common in automotive payloads, shared by the simulator and checksum inference."""

from __future__ import annotations


def _crc8_table(poly: int) -> list[int]:
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = ((c << 1) ^ poly) & 0xFF if c & 0x80 else (c << 1) & 0xFF
        table.append(c)
    return table


_J1850 = _crc8_table(0x1D)
_AUTOSAR = _crc8_table(0x2F)


def crc8_j1850(data: bytes, init: int = 0xFF, xorout: int = 0xFF) -> int:
    c = init
    for b in data:
        c = _J1850[c ^ b]
    return c ^ xorout


def crc8_autosar(data: bytes) -> int:
    c = 0xFF
    for b in data:
        c = _AUTOSAR[c ^ b]
    return c ^ 0xFF


def xor8(data: bytes) -> int:
    x = 0
    for b in data:
        x ^= b
    return x


def sum8(data: bytes) -> int:
    return sum(data) & 0xFF


def crc15_can(bits: list[int]) -> int:
    """CAN 2.0 CRC-15 over a bit list (used for exact on-wire frame length)."""
    crc = 0
    for bit in bits:
        nxt = bit ^ ((crc >> 14) & 1)
        crc = (crc << 1) & 0x7FFF
        if nxt:
            crc ^= 0x4599
    return crc


def _id_bytes(can_id: int) -> bytes:
    return bytes([can_id & 0xFF, (can_id >> 8) & 0xFF])


# name -> function(payload_without_checksum, can_id) -> int
MODELS = {
    "xor": lambda d, i: xor8(d),
    "sum": lambda d, i: sum8(d),
    "sum+id": lambda d, i: sum8(d + _id_bytes(i)),
    "xor+id": lambda d, i: xor8(d + _id_bytes(i)),
    "twos_complement_sum": lambda d, i: (-sum(d)) & 0xFF,
    "crc8_j1850": lambda d, i: crc8_j1850(d),
    "crc8_j1850_zero": lambda d, i: crc8_j1850(d, 0x00, 0x00),
    "crc8_autosar": lambda d, i: crc8_autosar(d),
    "crc8_j1850+id": lambda d, i: crc8_j1850(_id_bytes(i) + d),
}
