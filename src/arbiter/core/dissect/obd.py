"""OBD-II (SAE J1979 / ISO 15031-5) diagnostic services over ISO-TP."""

from __future__ import annotations

from .fields import Item, register
from .tables import NRC, OBD_INFO_TYPES, OBD_MODES, OBD_PIDS, decode_dtc, decode_vin, dtc_range_hint

P = register("obd", "OBD-II", "proto")
MODE = register("obd.mode", "Service (mode)")
REPLY = register("obd.reply", "Is a response", "bool")
PID = register("obd.pid", "Parameter identifier")
PIDN = register("obd.pid.name", "PID name", "str")
VALUE = register("obd.value", "Decoded PID value", "float")
UNIT = register("obd.unit", "Unit", "str")
DTC = register("obd.dtc", "Diagnostic trouble code", "str")
DTCN = register("obd.dtc.count", "Number of DTCs")
INFO = register("obd.infotype", "Vehicle information type")
VIN = register("obd.vin", "Vehicle identification number", "str")
TEXT = register("obd.text", "ASCII data", "str")
NRCF = register("obd.nrc", "Negative response code")
RAW = register("obd.data", "Raw data", "bytes")


def looks_like_obd(payload: bytes, can_id: int) -> bool:
    if not payload:
        return False
    s = payload[0]
    if s == 0x7F:
        return len(payload) >= 2 and 0x01 <= payload[1] <= 0x0A
    return 0x01 <= s <= 0x0A or 0x41 <= s <= 0x4A


def dissect(payload: bytes, base: int, source: str) -> tuple[Item, str]:
    root = Item(P, "OBD-II Diagnostics", offset=base, length=len(payload), source=source)

    def add(abbrev: str, label: str, value, off: int, length: int, severity: str = "") -> Item:
        # truncated PDUs must never produce a byte range past the end of the payload
        length = max(0, min(length, len(payload) - off))
        return root.add(abbrev, label, value, base + off if length else -1, length, source, severity)

    s = payload[0]
    if s == 0x7F and len(payload) >= 3:
        name = NRC.get(payload[2], (f"0x{payload[2]:02X}", ""))[0]
        add(MODE, f"Mode: 0x{payload[1]:02X} rejected", payload[1], 1, 1)
        add(NRCF, f"NRC: {name} (0x{payload[2]:02X})", payload[2], 2, 1, "warn")
        return root, f"OBD-II mode {payload[1]:02X} rejected: {name}"
    reply = s >= 0x41
    mode = s - 0x40 if reply else s
    mname = OBD_MODES.get(mode, "unknown mode")
    add(MODE, f"Mode: 0x{mode:02X} {mname}" + (" (response)" if reply else ""), mode, 0, 1)
    if reply:
        root.add(REPLY, "Response", True)
    body = payload[1:]
    if mode in (0x01, 0x02):
        if not reply:
            step = 2 if mode == 0x02 else 1
            pids = [body[i] for i in range(0, len(body), step)]
            for k, pid in enumerate(pids):
                add(PID, f"PID 0x{pid:02X}: {OBD_PIDS.get(pid, ('unknown',))[0]}", pid, 1 + k * step, 1)
            return root, "OBD-II request " + ", ".join(OBD_PIDS.get(p, (f"PID {p:02X}",))[0] for p in pids)
        i, parts = 0, []
        while i < len(body):
            pid = body[i]
            i += 1
            if mode == 0x02 and i < len(body):
                i += 1  # frame number
            name, unit, need, fn = OBD_PIDS.get(pid, (f"PID 0x{pid:02X}", "", len(body) - i, lambda d: d.hex()))
            chunk = body[i : i + need]
            if len(chunk) < need:
                break
            value = fn(chunk)
            pretty = f"{value:g}" if isinstance(value, (int, float)) else str(value)
            item = add(PID, f"PID 0x{pid:02X} {name}: {pretty} {unit}".rstrip(), pid, 1 + i - 1, 1 + need)
            item.add(PIDN, name, name)
            if isinstance(value, (int, float)):
                item.add(VALUE, f"Value: {pretty}", float(value), base + 1 + i, need, source)
            if unit:
                item.add(UNIT, f"Unit: {unit}", unit)
            parts.append(f"{name} = {pretty} {unit}".rstrip())
            i += need
        return root, "OBD-II " + "; ".join(parts)
    if mode in (0x03, 0x07, 0x0A):
        if not reply:
            return root, f"OBD-II request: {mname}"
        count = body[0] if body else 0
        add(DTCN, f"DTC count: {count}", count, 1, 1)
        codes = []
        for i in range(1, len(body) - 1, 2):
            if body[i] == 0 and body[i + 1] == 0:
                continue
            code = decode_dtc(body[i], body[i + 1])
            add(DTC, f"DTC {code}: {dtc_range_hint(code)}", code, 1 + i, 2)
            codes.append(code)
        return root, f"OBD-II {mname}: " + (" ".join(codes) if codes else "none")
    if mode == 0x04:
        return root, "OBD-II clear DTCs" + (" acknowledged" if reply else "")
    if mode == 0x09:
        itype = body[0] if body else 0
        iname = OBD_INFO_TYPES.get(itype, f"info type 0x{itype:02X}")
        add(INFO, f"Info type 0x{itype:02X}: {iname}", itype, 1, 1)
        if not reply:
            return root, f"OBD-II request {iname}"
        data = body[2:] if len(body) > 2 else b""
        if len(body) > 1:
            add(RAW, f"Data items: {body[1]}", body[1:2], 2, 1)
        text = "".join(chr(c) for c in data if 32 <= c < 127)
        if itype == 0x02:
            vin = text.lstrip("\x00 ")
            vi = decode_vin(vin)
            add(VIN, f"VIN: {vin}", vin, 3, len(data))
            for key in ("manufacturer", "region", "model_year", "check_digit_valid"):
                if key in vi:
                    root.add("obd.vin." + key, f"{key.replace('_', ' ').capitalize()}: {vi[key]}", vi[key])
            return root, f"OBD-II VIN {vin} ({vi.get('manufacturer')}, {vi.get('model_year', '?')})"
        if text:
            add(TEXT, f'Text: "{text}"', text, 3, len(data))
        return root, f"OBD-II {iname}: {text or data.hex()}"
    if body:
        add(RAW, f"Data: {body.hex(' ').upper()}", body, 1, len(body))
    return root, f"OBD-II mode 0x{mode:02X} {mname}"


for _k in ("manufacturer", "region", "model_year", "check_digit_valid"):
    register("obd.vin." + _k, f"VIN {_k.replace('_', ' ')}", "str")
