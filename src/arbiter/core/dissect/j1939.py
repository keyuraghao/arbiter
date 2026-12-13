"""SAE J1939 on 29-bit identifiers: priority, PGN, source and destination, with common heavy-duty parameter groups decoded."""

from __future__ import annotations

from ..frame import Frame
from .fields import Item, register

P = register("j1939", "SAE J1939", "proto")
PRIO = register("j1939.priority", "Priority")
PGN = register("j1939.pgn", "Parameter group number")
PGNN = register("j1939.pgn.name", "Parameter group name", "str")
SA = register("j1939.src", "Source address")
DA = register("j1939.dst", "Destination address")
SPN = register("j1939.spn", "Decoded parameter value", "float")
SPNN = register("j1939.spn.name", "Parameter name", "str")

# PGN -> (acronym, name, [(spn name, start byte, length bytes, scale, offset, unit)])
PGNS: dict[int, tuple[str, str, list[tuple[str, int, int, float, float, str]]]] = {
    59392: ("ACKM", "Acknowledgment", []),
    59904: ("RQST", "Request", []),
    60160: ("TP.DT", "Transport Protocol Data Transfer", []),
    60416: ("TP.CM", "Transport Protocol Connection Management", []),
    60928: ("AC", "Address Claimed", []),
    61441: ("EBC1", "Electronic Brake Controller 1", [("Brake pedal position", 1, 1, 0.4, 0, "%")]),
    61442: ("ETC1", "Electronic Transmission Controller 1", [("Output shaft speed", 1, 2, 0.125, 0, "rpm")]),
    61443: (
        "EEC2",
        "Electronic Engine Controller 2",
        [("Accelerator pedal position 1", 1, 1, 0.4, 0, "%"), ("Engine percent load", 2, 1, 1, 0, "%")],
    ),
    61444: (
        "EEC1",
        "Electronic Engine Controller 1",
        [("Actual engine percent torque", 2, 1, 1, -125, "%"), ("Engine speed", 3, 2, 0.125, 0, "rpm")],
    ),
    61445: (
        "ETC2",
        "Electronic Transmission Controller 2",
        [("Selected gear", 0, 1, 1, -125, ""), ("Current gear", 3, 1, 1, -125, "")],
    ),
    64965: ("ECUID", "ECU Identification Information", []),
    65215: ("EBC2", "Wheel Speed Information", [("Front axle speed", 0, 2, 1 / 256, 0, "km/h")]),
    65226: ("DM1", "Active Diagnostic Trouble Codes", []),
    65227: ("DM2", "Previously Active Diagnostic Trouble Codes", []),
    65248: ("VD", "Vehicle Distance", [("Total vehicle distance", 4, 4, 0.125, 0, "km")]),
    65253: ("HOURS", "Engine Hours, Revolutions", [("Engine total hours", 0, 4, 0.05, 0, "h")]),
    65259: ("CI", "Component Identification", []),
    65260: ("VI", "Vehicle Identification", []),
    65262: (
        "ET1",
        "Engine Temperature 1",
        [("Engine coolant temperature", 0, 1, 1, -40, "°C"), ("Fuel temperature", 1, 1, 1, -40, "°C")],
    ),
    65263: ("EFL/P1", "Engine Fluid Level/Pressure 1", [("Engine oil pressure", 3, 1, 4, 0, "kPa")]),
    65265: ("CCVS", "Cruise Control/Vehicle Speed", [("Wheel-based vehicle speed", 1, 2, 1 / 256, 0, "km/h")]),
    65266: ("LFE", "Fuel Economy (Liquid)", [("Fuel rate", 0, 2, 0.05, 0, "L/h")]),
    65269: (
        "AMB",
        "Ambient Conditions",
        [("Barometric pressure", 0, 1, 0.5, 0, "kPa"), ("Ambient air temperature", 3, 2, 0.03125, -273, "°C")],
    ),
    65270: ("IC1", "Inlet/Exhaust Conditions 1", [("Intake manifold pressure", 1, 1, 2, 0, "kPa")]),
    65271: ("VEP1", "Vehicle Electrical Power 1", [("Battery potential", 6, 2, 0.05, 0, "V")]),
    65276: ("DD", "Dash Display", [("Fuel level 1", 1, 1, 0.4, 0, "%")]),
    65132: ("TCO1", "Tachograph", [("Tachograph vehicle speed", 6, 2, 1 / 256, 0, "km/h")]),
}


def split_id(can_id: int) -> dict[str, int]:
    prio = (can_id >> 26) & 0x7
    edp = (can_id >> 25) & 1
    dp = (can_id >> 24) & 1
    pf = (can_id >> 16) & 0xFF
    ps = (can_id >> 8) & 0xFF
    sa = can_id & 0xFF
    if pf < 240:
        pgn, da = (edp << 17) | (dp << 16) | (pf << 8), ps
    else:
        pgn, da = (edp << 17) | (dp << 16) | (pf << 8) | ps, 0xFF
    return {"priority": prio, "pgn": pgn, "pf": pf, "ps": ps, "sa": sa, "da": da}


def dissect(frame: Frame) -> tuple[Item, str]:
    parts = split_id(frame.arbitration_id)
    pgn = parts["pgn"]
    acr, name, spns = PGNS.get(
        pgn, ("", "proprietary" if pgn in (0xEF00, 0xFF00) or 0xFF00 <= pgn <= 0xFFFF else "unknown", [])
    )
    if pgn == 0xDA00:
        acr, name = "DIAG", "ISO 15765 diagnostics (physical)"
    elif pgn == 0xDB00:
        acr, name = "DIAG", "ISO 15765 diagnostics (functional)"
    root = Item(P, f"SAE J1939, PGN {pgn} {acr} {name}".replace("  ", " "))
    root.add(PRIO, f"Priority: {parts['priority']}", parts["priority"])
    root.add(PGN, f"PGN: {pgn} (0x{pgn:05X})", pgn)
    root.add(PGNN, f"Name: {name}", name)
    root.add(SA, f"Source address: 0x{parts['sa']:02X}", parts["sa"])
    root.add(
        DA, f"Destination address: 0x{parts['da']:02X}" + (" (global)" if parts["da"] == 0xFF else ""), parts["da"]
    )
    info = f"J1939 {acr or 'PGN'} {pgn} SA=0x{parts['sa']:02X}" + (
        "" if parts["da"] == 0xFF else f" DA=0x{parts['da']:02X}"
    )
    data = frame.data
    for spn_name, start, length, scale, offset, unit in spns:
        raw = data[start : start + length]
        if len(raw) < length or all(b == 0xFF for b in raw):
            continue
        value = int.from_bytes(raw, "little") * scale + offset
        item = root.add(SPN, f"{spn_name}: {value:g} {unit}".rstrip(), value, start, length)
        item.add(SPNN, spn_name, spn_name)
        info += f" {spn_name}={value:g}{unit}"
    if pgn == 60416 and data:
        ctrl = {16: "RTS", 17: "CTS", 19: "EndOfMsgAck", 32: "BAM", 255: "Abort"}.get(data[0], f"0x{data[0]:02X}")
        info += f" {ctrl}"
        if len(data) >= 8 and data[0] in (16, 32):
            info += f" size={data[1] | data[2] << 8} packets={data[3]} PGN={data[5] | data[6] << 8 | data[7] << 16}"
    return root, info
