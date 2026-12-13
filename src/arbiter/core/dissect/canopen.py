"""CANopen (CiA 301): the 11-bit COB-ID splits into a 4-bit function code and 7-bit node id. Enabled through Decode As."""

from __future__ import annotations

from ..frame import Frame
from .fields import Item, register

P = register("canopen", "CANopen", "proto")
FC = register("canopen.function", "Function", "str")
NODE = register("canopen.node", "Node id")
NMT = register("canopen.nmt", "NMT command", "str")
STATE = register("canopen.state", "Heartbeat state", "str")
IDX = register("canopen.sdo.index", "Object dictionary index")
SUBIDX = register("canopen.sdo.subindex", "Object dictionary sub-index")
EMCY = register("canopen.emcy", "Emergency error code")

NMT_CMDS = {
    0x01: "Start remote node",
    0x02: "Stop remote node",
    0x80: "Enter pre-operational",
    0x81: "Reset node",
    0x82: "Reset communication",
}
HB_STATES = {0x00: "Boot-up", 0x04: "Stopped", 0x05: "Operational", 0x7F: "Pre-operational"}


def function_of(cob: int) -> str:
    fc, node = cob >> 7, cob & 0x7F
    if cob == 0:
        return "NMT"
    if cob == 0x80:
        return "SYNC"
    return (
        {
            1: "EMCY",
            2: "TIME",
            3: "TPDO1",
            4: "RPDO1",
            5: "TPDO2",
            6: "RPDO2",
            7: "TPDO3",
            8: "RPDO3",
            9: "TPDO4",
            10: "RPDO4",
            11: "SDO tx",
            12: "SDO rx",
            14: "Heartbeat",
        }.get(fc, f"FC{fc}")
        if node or fc == 2
        else f"FC{fc}"
    )


def dissect(frame: Frame) -> tuple[Item, str]:
    cob = frame.arbitration_id & 0x7FF
    func = function_of(cob)
    node = cob & 0x7F
    d = frame.data
    root = Item(P, f"CANopen {func}")
    root.add(FC, f"Function: {func}", func)
    if func not in ("NMT", "SYNC", "TIME"):
        root.add(NODE, f"Node: {node}", node)
    info = f"CANopen {func}" + (f" node {node}" if func not in ("NMT", "SYNC", "TIME") else "")
    if func == "NMT" and len(d) >= 2:
        cmd = NMT_CMDS.get(d[0], f"0x{d[0]:02X}")
        root.add(NMT, f"Command: {cmd}", cmd, 0, 1)
        info += f" {cmd} -> {'all nodes' if d[1] == 0 else f'node {d[1]}'}"
    elif func == "Heartbeat" and d:
        st = HB_STATES.get(d[0] & 0x7F, f"0x{d[0]:02X}")
        root.add(STATE, f"State: {st}", st, 0, 1)
        info += f" {st}"
    elif func.startswith("SDO") and len(d) >= 4:
        cs = d[0] >> 5
        index = d[1] | d[2] << 8
        root.add(IDX, f"Index: 0x{index:04X}", index, 1, 2)
        root.add(SUBIDX, f"Sub-index: {d[3]}", d[3], 3, 1)
        verbs = {
            "SDO rx": {1: "download", 2: "upload request", 4: "abort"},
            "SDO tx": {2: "upload response", 3: "download ack", 4: "abort"},
        }
        info += f" {verbs.get(func, {}).get(cs, f'cs={cs}')} 0x{index:04X}:{d[3]}"
        if cs == 4 and len(d) >= 8:
            info += f" abort 0x{int.from_bytes(d[4:8], 'little'):08X}"
    elif func == "EMCY" and len(d) >= 2:
        code = d[0] | d[1] << 8
        root.add(EMCY, f"Error code: 0x{code:04X}", code, 0, 2, severity="warn" if code else "")
        info += f" error 0x{code:04X}"
    return root, info
