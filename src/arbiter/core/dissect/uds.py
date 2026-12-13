"""Unified Diagnostic Services (ISO 14229) and KWP2000 (ISO 14230) application layer over ISO-TP."""

from __future__ import annotations

from .fields import Item, register
from .tables import (
    ASCII_DIDS,
    COMM_CONTROL,
    DIDS,
    DTC_SETTING,
    DTC_STATUS_BITS,
    NRC,
    READ_DTC_SUB,
    RESET_TYPES,
    ROUTINE_CONTROL,
    SESSIONS,
    UDS_SERVICES,
    decode_dtc,
    decode_vin,
)

P = register("uds", "Unified Diagnostic Services", "proto")
SID = register("uds.sid", "Service identifier")
SNAME = register("uds.service", "Service name", "str")
REPLY = register("uds.reply", "Is a positive response", "bool")
NEG = register("uds.negative", "Is a negative response", "bool")
SUB = register("uds.subfunction", "Sub-function")
SUPP = register("uds.suppress_reply", "Suppress positive response bit", "bool")
SESS = register("uds.session", "Diagnostic session")
RESET = register("uds.reset", "Reset type")
DID = register("uds.did", "Data identifier")
DIDN = register("uds.did.name", "Data identifier name", "str")
DIDV = register("uds.did.value", "Data identifier value", "bytes")
TEXT = register("uds.text", "ASCII rendering of data", "str")
VIN = register("uds.vin", "Vehicle identification number", "str")
LEVEL = register("uds.sa.level", "Security access level")
SEED = register("uds.sa.seed", "Security access seed", "bytes")
KEY = register("uds.sa.key", "Security access key", "bytes")
NRCF = register("uds.nrc", "Negative response code")
NRCN = register("uds.nrc.name", "Negative response code name", "str")
RSID = register("uds.rejected_sid", "Service rejected by negative response")
DTC = register("uds.dtc", "Diagnostic trouble code", "str")
DTCS = register("uds.dtc.status", "DTC status byte")
ADDR = register("uds.memory.address", "Memory address")
SIZE = register("uds.memory.size", "Memory size")
ROUT = register("uds.routine", "Routine identifier")
BSC = register("uds.block_counter", "Transfer block sequence counter")
DATA = register("uds.data", "Service data", "bytes")
CTRL = register("uds.control", "Control type", "str")


def _ascii(b: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in b)


def service_name(sid: int) -> str:
    base = sid - 0x40 if 0x40 <= sid < 0x80 or sid >= 0xC0 else sid
    return UDS_SERVICES.get(base, (f"Unknown service 0x{base:02X}", "?"))[0]


def dissect(payload: bytes, base: int, source: str) -> tuple[Item, str]:
    """Dissect one complete UDS PDU. `base` is where payload[0] sits in `source` so the hex pane can highlight it."""
    sid = payload[0]
    root = Item(P, "Unified Diagnostic Services", offset=base, length=len(payload), source=source)

    def add(abbrev: str, label: str, value, off: int, length: int, severity: str = "") -> Item:
        # truncated PDUs must never produce a byte range past the end of the payload
        length = max(0, min(length, len(payload) - off))
        return root.add(abbrev, label, value, base + off if length else -1, length, source, severity)

    if sid == 0x7F and len(payload) >= 3:
        rejected, code = payload[1], payload[2]
        name, short = NRC.get(code, (f"reserved/OEM 0x{code:02X}", "?"))
        add(SID, "Service: NegativeResponse (0x7F)", sid, 0, 1)
        root.add(NEG, "Negative response", True)
        add(RSID, f"Rejected service: {service_name(rejected)} (0x{rejected:02X})", rejected, 1, 1)
        add(NRCF, f"NRC: {name} (0x{code:02X}, {short})", code, 2, 1, "note" if code == 0x78 else "warn")
        root.add(NRCN, name, name)
        root.add(SNAME, service_name(rejected), service_name(rejected))
        return root, f"UDS NRC {service_name(rejected)}: {name} (0x{code:02X})"

    is_reply = 0x40 <= sid < 0x80 or sid >= 0xC0
    req = sid - 0x40 if is_reply else sid
    name = service_name(sid)
    add(SID, f"Service: {name} {'Response' if is_reply else 'Request'} (0x{sid:02X})", sid, 0, 1)
    root.add(SNAME, name, name)
    if is_reply:
        root.add(REPLY, "Positive response", True)
    rest = payload[1:]
    info = f"UDS {name} {'+Resp' if is_reply else 'Req'}"
    has_sub = req in (0x10, 0x11, 0x19, 0x27, 0x28, 0x31, 0x3E, 0x85, 0x86, 0x87, 0x83, 0x29)
    sub = None
    if has_sub and rest:
        sub = rest[0] & 0x7F
        add(SUB, f"Sub-function: 0x{sub:02X}", sub, 1, 1)
        if rest[0] & 0x80 and not is_reply:
            root.add(SUPP, "suppressPosRspMsgIndicationBit set", True)
    if req == 0x10 and sub is not None:
        sname = SESSIONS.get(sub, f"OEM session 0x{sub:02X}")
        add(SESS, f"Session: {sname}", sub, 1, 1)
        info += f" {sname}"
        if is_reply and len(rest) >= 5:
            p2 = int.from_bytes(rest[1:3], "big")
            p2s = int.from_bytes(rest[3:5], "big") * 10
            add(DATA, f"P2 server max {p2} ms, P2* {p2s} ms", rest[1:5], 2, 4)
    elif req == 0x11 and sub is not None:
        rname = RESET_TYPES.get(sub, f"0x{sub:02X}")
        add(RESET, f"Reset type: {rname}", sub, 1, 1)
        info += f" {rname}"
    elif req == 0x27 and sub is not None:
        level = (sub + 1) // 2
        root.add(LEVEL, f"Security level: {level}", level)
        if sub % 2:
            if is_reply:
                seed = rest[1:]
                add(
                    SEED,
                    f"Seed: {seed.hex(' ').upper()}" + (" (already unlocked)" if seed and not any(seed) else ""),
                    seed,
                    2,
                    len(seed),
                )
                info += f" seed L{level} {seed.hex().upper()}"
            else:
                info += f" requestSeed L{level}"
        elif is_reply:
            info += f" key accepted L{level}"
        else:
            key = rest[1:]
            add(KEY, f"Key: {key.hex(' ').upper()}", key, 2, len(key))
            info += f" sendKey L{level} {key.hex().upper()}"
    elif req in (0x22, 0x2E, 0x24, 0x2F) and len(rest) >= 2:
        did = int.from_bytes(rest[:2], "big")
        dname = DIDS.get(did, "manufacturer specific")
        add(DID, f"Data identifier: 0x{did:04X} ({dname})", did, 1, 2)
        root.add(DIDN, dname, dname)
        info += f" DID 0x{did:04X}"
        value = rest[2:]
        if req == 0x22 and not is_reply and len(rest) > 2:
            extra = [int.from_bytes(rest[i : i + 2], "big") for i in range(2, len(rest) - 1, 2)]
            for k, d in enumerate(extra):
                add(DID, f"Data identifier: 0x{d:04X} ({DIDS.get(d, 'manufacturer specific')})", d, 3 + 2 * k, 2)
            info += "".join(f",0x{d:04X}" for d in extra)
        elif value and (is_reply or req == 0x2E):
            add(DIDV, f"Value: {value.hex(' ').upper()}", value, 3, len(value))
            text = _ascii(value)
            if did in ASCII_DIDS or sum(32 <= c < 127 for c in value) >= 0.8 * len(value):
                root.add(TEXT, f'Text: "{text}"', text)
                info += f' "{text.strip(".")}"'
            if did == 0xF190:
                vin = text.strip(". ")
                vi = decode_vin(vin)
                root.add(VIN, f"VIN: {vin} ({vi.get('manufacturer')}, {vi.get('model_year', '?')})", vin)
    elif req == 0x19 and sub is not None:
        info += f" {READ_DTC_SUB.get(sub, f'sub 0x{sub:02X}')}"
        if is_reply and sub in (0x02, 0x0A, 0x0B, 0x0E) and len(rest) >= 2:
            add(DATA, f"Status availability mask: 0x{rest[1]:02X}", rest[1:2], 2, 1)
            codes: list[str] = []
            for i in range(2, len(rest) - 3, 4):
                dtc_code = f"{decode_dtc(rest[i], rest[i + 1])}-{rest[i + 2]:02X}"
                status = rest[i + 3]
                flags = ", ".join(n for b, n in enumerate(DTC_STATUS_BITS) if status & (1 << b))
                item = add(DTC, f"DTC {dtc_code} status 0x{status:02X} [{flags}]", dtc_code, 1 + i, 4)
                item.add(DTCS, f"Status: 0x{status:02X}", status, base + 1 + i + 3, 1, source)
                codes.append(dtc_code)
            info += f" {len(codes)} DTC(s)" + (": " + " ".join(codes[:4]) if codes else "")
        elif not is_reply and len(rest) >= 2:
            add(DATA, f"DTC status mask: 0x{rest[1]:02X}", rest[1:2], 2, 1)
    elif req == 0x14 and len(rest) >= 3 and not is_reply:
        group = int.from_bytes(rest[:3], "big")
        add(DATA, "Group of DTC: all groups" if group == 0xFFFFFF else f"Group of DTC: 0x{group:06X}", rest[:3], 1, 3)
    elif req in (0x23, 0x3D, 0x34, 0x35) and not is_reply:
        off = 2 if req in (0x34, 0x35) else 1
        if len(payload) > off:
            alfid = payload[off]
            alen, slen = alfid & 0xF, alfid >> 4
            addr = int.from_bytes(payload[off + 1 : off + 1 + alen], "big")
            size = int.from_bytes(payload[off + 1 + alen : off + 1 + alen + slen], "big")
            add(ADDR, f"Memory address: 0x{addr:0{alen * 2}X}", addr, off + 1, alen)
            add(SIZE, f"Memory size: {size} (0x{size:X})", size, off + 1 + alen, slen)
            info += f" @0x{addr:X} size {size}"
            if req == 0x3D and len(payload) > off + 1 + alen + slen:
                add(
                    DATA,
                    "Data to write",
                    payload[off + 1 + alen + slen :],
                    off + 1 + alen + slen,
                    len(payload) - off - 1 - alen - slen,
                )
    elif req == 0x36 and rest:
        add(BSC, f"Block sequence counter: {rest[0]}", rest[0], 1, 1)
        info += f" block {rest[0]} ({len(rest) - 1} bytes)"
    elif req == 0x31 and len(rest) >= 3:
        rid = int.from_bytes(rest[1:3], "big")
        add(ROUT, f"Routine: 0x{rid:04X} ({ROUTINE_CONTROL.get(sub or 0, '?')})", rid, 2, 2)
        info += f" {ROUTINE_CONTROL.get(sub or 0, '')} 0x{rid:04X}"
    elif req == 0x28 and sub is not None:
        ctrl = COMM_CONTROL.get(sub, f"0x{sub:02X}")
        root.add(CTRL, f"Control: {ctrl}", ctrl)
        info += f" {ctrl}"
    elif req == 0x85 and sub is not None:
        ctrl = DTC_SETTING.get(sub, f"0x{sub:02X}")
        root.add(CTRL, f"DTC setting: {ctrl}", ctrl)
        info += f" {ctrl}"
    elif req == 0x1A and rest:
        add(SUB, f"Identification option: 0x{rest[0]:02X}", rest[0], 1, 1)
        if is_reply and len(rest) > 1:
            text = _ascii(rest[1:])
            root.add(TEXT, f'Text: "{text}"', text)
    elif req == 0x21 and rest:
        add(SUB, f"Local identifier: 0x{rest[0]:02X}", rest[0], 1, 1)
        info += f" LID 0x{rest[0]:02X}"
    tail_start = 1 + (1 if has_sub else 0)
    if len(payload) > tail_start and req not in (
        0x22,
        0x2E,
        0x19,
        0x23,
        0x3D,
        0x34,
        0x35,
        0x36,
        0x31,
        0x27,
        0x10,
        0x14,
    ):
        add(
            DATA,
            f"Data: {payload[tail_start:].hex(' ').upper()}",
            payload[tail_start:],
            tail_start,
            len(payload) - tail_start,
        )
    return root, info
