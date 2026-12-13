"""The dissection pipeline: CAN -> (ISO-TP -> OBD-II | UDS) | J1939 | CANopen, plus DBC signal decoding on any frame."""

from __future__ import annotations

from array import array
from dataclasses import dataclass, field
from math import isnan

from ..dbc import Database
from ..frame import Frame
from . import canopen, isotp, j1939, obd, uds
from .custom import CustomProtocol
from .fields import Dissection, Item, register

F_CAN = register("can", "Controller Area Network", "proto")
F_ID = register("can.id", "Arbitration identifier")
F_EXT = register("can.extended", "29-bit extended identifier", "bool")
F_RTR = register("can.rtr", "Remote transmission request", "bool")
F_ERR = register("can.err", "Error frame", "bool")
F_FD = register("can.fd", "CAN FD frame", "bool")
F_BRS = register("can.brs", "CAN FD bit rate switch", "bool")
F_ESI = register("can.esi", "CAN FD error state indicator", "bool")
F_DLC = register("can.dlc", "Data length code")
F_LEN = register("can.len", "Payload length in bytes")
F_DATA = register("can.data", "Payload", "bytes")
F_CH = register("can.channel", "Capture interface", "str")
F_DIR = register("can.dir", "Direction (rx or tx)", "str")
F_PER = register("can.period", "Milliseconds since the previous frame with this id on this channel", "float")
F_NUM = register("frame.number", "Frame number")
F_TIME = register("frame.time", "Epoch timestamp", "float")
F_REL = register("frame.time_relative", "Seconds since first frame", "float")
F_LABEL = register("frame.label", "Ground-truth label from a labelled dataset", "str")
F_ERRC = register("can.err.class", "Error class", "str")
F_TXE = register("can.err.tx_count", "Transmit error counter")
F_RXE = register("can.err.rx_count", "Receive error counter")
F_DBC = register("dbc", "DBC-decoded message", "proto")
F_DBCM = register("dbc.message", "DBC message name", "str")

ERR_CLASSES = [
    (0x001, "TX timeout"),
    (0x002, "lost arbitration"),
    (0x004, "controller problem"),
    (0x008, "protocol violation"),
    (0x010, "transceiver status"),
    (0x020, "no ACK on transmission"),
    (0x040, "bus off"),
    (0x080, "bus error"),
    (0x100, "controller restarted"),
    (0x200, "error counters"),
]
CTRL_BITS = [
    (0x01, "RX buffer overflow"),
    (0x02, "TX buffer overflow"),
    (0x04, "RX warning level"),
    (0x08, "TX warning level"),
    (0x10, "RX error passive"),
    (0x20, "TX error passive"),
    (0x40, "back to error active"),
]
PROT_BITS = [
    (0x01, "single bit error"),
    (0x02, "frame format error"),
    (0x04, "bit stuffing error"),
    (0x08, "unable to send dominant bit"),
    (0x10, "unable to send recessive bit"),
    (0x20, "bus overload"),
    (0x40, "active error announcement"),
    (0x80, "error during transmission"),
]


@dataclass
class DissectConfig:
    """Knobs equivalent to Wireshark's protocol preferences and Decode As table."""

    isotp_ids: set[int] = field(default_factory=set)
    extended_addressing: set[int] = field(default_factory=set)
    learn_isotp: bool = True
    j1939: bool = True
    canopen: bool = False
    decode_as: dict[int, str] = field(default_factory=dict)  # id -> isotp | canopen | j1939 | raw
    dbc: Database | None = None
    protocols: list[CustomProtocol] = field(default_factory=list)


def plain_info(frame: Frame) -> str:
    if frame.remote:
        return f"{frame.id_str()} remote request DLC {frame.dlc}"
    return f"{frame.id_str()} [{frame.dlc}] {frame.data_hex()}"


class PeriodTable:
    """Milliseconds since the previous frame with the same id, stored as a float array aligned to absolute frame indices.

    About 8 bytes per frame instead of a dict entry (~100 bytes). Supports the small dict-like API the store and GUI use."""

    def __init__(self) -> None:
        self.base = 0
        self.values = array("d")

    def __setitem__(self, index: int, value: float) -> None:
        pos = index - self.base
        if pos < len(self.values):
            self.values[pos] = value
            return
        if pos > len(self.values):
            self.values.extend([_NAN] * (pos - len(self.values)))
        self.values.append(value)

    def get(self, index: int, default: float | None = None) -> float | None:
        pos = index - self.base
        if 0 <= pos < len(self.values):
            v = self.values[pos]
            if not isnan(v):
                return v
        return default

    def __contains__(self, index: int) -> bool:
        return self.get(index) is not None

    def __iter__(self):
        return (self.base + k for k, v in enumerate(self.values) if not isnan(v))

    def trim(self, new_base: int) -> None:
        cut = min(max(0, new_base - self.base), len(self.values))
        del self.values[:cut]
        self.base += cut

    def mark(self, index: int) -> None:
        """Reserve a slot (NaN) for a frame without a previous frame of the same id."""
        self[index] = _NAN


_NAN = float("nan")


class Engine:
    def __init__(self, config: DissectConfig | None = None) -> None:
        self.config = config or DissectConfig()
        self.reset()

    def reset(self) -> None:
        c = self.config
        extra = set(c.isotp_ids) | {i for i, p in c.decode_as.items() if p == "isotp"}
        self.isotp = isotp.IsoTpReassembler(c.extended_addressing, extra, c.learn_isotp)
        self.events: dict[int, isotp.IsoTpEvent] = {}
        self.periods = PeriodTable()
        self._last: dict[tuple[str, int, bool], float] = {}
        self.first_ts: float | None = None
        if c.dbc is not None:
            for msg in c.dbc.messages.values():
                for s in msg.signals:
                    register(f"dbc.{s.name}", f"{msg.name}.{s.name}" + (f" [{s.unit}]" if s.unit else ""), "float")
        for proto in c.protocols:
            proto.register_fields()

    def feed(self, index: int, frame: Frame) -> tuple[str, str | None]:
        """Advance stateful decoders with the next frame in capture order and return (protocol, info) for the list."""
        if self.first_ts is None:
            self.first_ts = frame.timestamp
        key = (frame.channel, frame.arbitration_id, frame.extended)
        last = self._last.get(key)
        self.periods[index] = (frame.timestamp - last) * 1000 if last is not None else _NAN
        self._last[key] = frame.timestamp
        mode = self.config.decode_as.get(frame.arbitration_id)
        if mode in (None, "isotp") and not frame.error:
            ev = self.isotp.feed(index, frame)
            if ev is not None:
                self.events[index] = ev
        # Fast path: plain classic or FD frames that no dissector claims need no protocol tree for the list summary.
        if (
            index not in self.events
            and not frame.error
            and mode in (None, "isotp")
            and not frame.extended
            and not self.config.canopen
            and not self.config.protocols
            and self.config.dbc is None
        ):
            return ("CAN FD" if frame.fd else "CAN"), None  # Info text is derived on demand: see plain_info
        d = self.dissect(index, frame)
        return d.protocol, d.info

    def dissect(self, index: int, frame: Frame) -> Dissection:
        tree: list[Item] = [self._base(index, frame)]
        protocol = "CAN FD" if frame.fd else "CAN"
        info = plain_info(frame)
        reassembled: bytes | None = None
        if frame.error:
            item, info = self._error(frame)
            tree.append(item)
            return Dissection(index, "CAN ERR", info, tree)
        mode = self.config.decode_as.get(frame.arbitration_id)
        if mode == "raw":
            return Dissection(index, protocol, info, tree)
        ev = self.events.get(index)
        if ev is not None:
            item, info = isotp.dissect(ev, frame)
            tree.append(item)
            protocol = "ISO-TP"
            payload = ev.payload if ev.complete else (frame.data[ev.offset :] if ev.kind == "FF" else b"")
            if payload:
                multi = ev.complete and len(ev.frames) > 1
                if multi:
                    reassembled = ev.payload
                base, source = (0, "reassembled") if multi else (ev.offset, "frame")
                upper = obd if obd.looks_like_obd(payload, frame.arbitration_id) else uds
                try:
                    uitem, uinfo = upper.dissect(payload, base, source)
                except (IndexError, ValueError):
                    uitem, uinfo = None, ""
                if uitem is not None:
                    if ev.complete:
                        tree.append(uitem)
                        protocol = "OBD-II" if upper is obd else "UDS"
                        info = uinfo + (f"  [{len(ev.frames)} frames]" if multi else "")
                    else:
                        info += f" [{uinfo}...]"
        elif (custom := self._custom(frame)) is not None:
            item, info, protocol = custom
            tree.append(item)
        elif mode == "canopen" or (self.config.canopen and not frame.extended):
            item, info = canopen.dissect(frame)
            tree.append(item)
            protocol = "CANopen"
        elif frame.extended and (mode == "j1939" or (self.config.j1939 and mode is None)):
            item, info = j1939.dissect(frame)
            tree.append(item)
            protocol = "J1939"
        db = self.config.dbc
        if db is not None and not frame.remote:
            msg = db.lookup(frame.arbitration_id, frame.extended)
            if msg is not None:
                dbc_item = Item(
                    F_DBC,
                    f"DBC {msg.name}" + (f" ({msg.comment})" if msg.comment else ""),
                    offset=0,
                    length=len(frame.data),
                )
                dbc_item.add(F_DBCM, f"Message: {msg.name}", msg.name)
                parts = []
                for sig, value in msg.decode(frame.data):
                    bytes_used = sorted({b for b, _ in sig.bit_positions()})
                    text = sig.choices.get(int(value), "") if sig.choices else ""
                    pretty = f"{value:g}" + (f" {sig.unit}" if sig.unit else "") + (f" ({text})" if text else "")
                    dbc_item.add(
                        f"dbc.{sig.name}",
                        f"{sig.name}: {pretty}",
                        value,
                        bytes_used[0],
                        bytes_used[-1] - bytes_used[0] + 1,
                    )
                    parts.append(f"{sig.name}={pretty}")
                tree.append(dbc_item)
                if protocol in ("CAN", "CAN FD"):
                    protocol = "DBC"
                    info = f"{msg.name}: " + "  ".join(parts)
        return Dissection(index, protocol, info, tree, reassembled)

    def _custom(self, frame: Frame) -> tuple[Item, str, str] | None:
        for proto in self.config.protocols:
            out = proto.dissect(frame)
            if out is not None:
                return out[0], out[1], proto.name.upper()
        return None

    def _base(self, index: int, frame: Frame) -> Item:
        root = Item(
            F_CAN,
            f"Controller Area Network{' FD' if frame.fd else ''}, ID 0x{frame.id_str()}, Length {len(frame.data)}",
            offset=0,
            length=len(frame.data),
        )
        root.add(F_NUM, f"Frame number: {index + 1}", index + 1)
        root.add(F_TIME, f"Timestamp: {frame.timestamp:.6f}", frame.timestamp)
        if self.first_ts is not None:
            root.add(
                F_REL,
                f"Time since first frame: {frame.timestamp - self.first_ts:.6f} s",
                frame.timestamp - self.first_ts,
            )
        if frame.channel:
            root.add(F_CH, f"Interface: {frame.channel}", frame.channel)
        root.add(F_DIR, f"Direction: {'transmitted' if frame.tx else 'received'}", "tx" if frame.tx else "rx")
        root.add(F_ID, f"Identifier: 0x{frame.id_str()} ({frame.arbitration_id})", frame.arbitration_id)
        root.add(F_EXT, f"Extended (29-bit): {frame.extended}", frame.extended)
        root.add(F_RTR, f"Remote request: {frame.remote}", frame.remote)
        if frame.fd:
            root.add(F_FD, "CAN FD: True", True)
            root.add(F_BRS, f"Bit rate switch: {frame.brs}", frame.brs)
            root.add(F_ESI, f"Error state indicator: {frame.esi}", frame.esi)
        root.add(F_DLC, f"DLC: {frame.dlc}", frame.dlc)
        root.add(F_LEN, f"Length: {len(frame.data)}", len(frame.data))
        if frame.data:
            root.add(F_DATA, f"Data: {frame.data_hex()}", frame.data, 0, len(frame.data))
        period = self.periods.get(index)
        if period is not None:
            root.add(F_PER, f"Since previous 0x{frame.id_str()}: {period:.3f} ms", period)
        if frame.label:
            root.add(F_LABEL, f"Label: {frame.label}", frame.label)
        return root

    def _error(self, frame: Frame) -> tuple[Item, str]:
        cls = frame.arbitration_id
        d = frame.data + bytes(8 - len(frame.data)) if len(frame.data) < 8 else frame.data
        root = Item(F_ERR, "CAN error frame", True, severity="error")
        names = [n for bit, n in ERR_CLASSES if cls & bit]
        for n in names:
            root.add(F_ERRC, f"Class: {n}", n, severity="error" if n in ("bus off", "bus error") else "warn")
        if cls & 0x004:
            for bit, n in CTRL_BITS:
                if d[1] & bit:
                    root.add(F_ERRC, f"Controller: {n}", n, 1, 1)
        if cls & 0x008:
            for bit, n in PROT_BITS:
                if d[2] & bit:
                    root.add(F_ERRC, f"Protocol: {n}", n, 2, 1)
        if cls & 0x200 or d[6] or d[7]:
            root.add(F_TXE, f"TX error counter: {d[6]}", d[6], 6, 1)
            root.add(F_RXE, f"RX error counter: {d[7]}", d[7], 7, 1)
        return root, "Error frame: " + (", ".join(names) or "unspecified")
