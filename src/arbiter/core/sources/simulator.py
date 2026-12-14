"""A virtual vehicle: an ICSim-style practice target that needs no hardware, no root and no Linux.

Seeded and deterministic. Level 0 emits only the target signals, level 1 adds background noise, level 2 moves the target ids, level 3 also randomises the target byte positions (the ICSim difficulty idea from Chapter 5). The virtual cluster obeys frames sent to it, so replaying a recorded door-unlock frame unlocks the virtual doors.
"""

from __future__ import annotations

import functools
import heapq
import math
import random
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..checksums import crc8_j1850, sum8, xor8
from ..frame import Frame
from .base import Source

VIN = "1G1ZT53826F109149"
SERIAL = "AB12345678CDEF"
DTCS = bytes([0x02, 0x00, 0x68, 0xC1, 0x07])  # P0068, U0107


def sa_key(seed: int) -> int:
    """The virtual ECU's seed-key algorithm (deliberately simple: rotate left 7, xor a constant)."""
    rot = ((seed << 7) | (seed >> 25)) & 0xFFFFFFFF
    return rot ^ 0x5A5AA5A5


@dataclass
class VehicleState:
    speed: float = 0.0  # km/h shown on the cluster
    rpm: float = 800.0
    coolant: float = 20.0
    throttle: float = 0.0
    doors_locked: int = 0b1111  # bit per door: driver, passenger, rear left, rear right
    turn_left: bool = False
    turn_right: bool = False
    blink: bool = False
    accelerating: bool | None = None  # None: follow the scripted drive; True/False: manual control
    odometer: float = 12345.6
    spoofed_speed_until: float = -1.0
    extra: dict = field(default_factory=dict)


@dataclass
class Layout:
    speed_id: int = 0x244
    speed_byte: int = 3
    rpm_id: int = 0x110
    rpm_byte: int = 1
    door_id: int = 0x19B
    door_byte: int = 2
    turn_id: int = 0x188
    turn_byte: int = 0
    temp_id: int = 0x510
    temp_byte: int = 1


ATTACKS = ("none", "injection", "dos", "fuzzy")


class VehicleSimulator(Source):
    kind = "sim"
    virtual = True
    can_send = True

    def __init__(
        self,
        uri: str = "sim:",
        seed: int = 1,
        level: int = 1,
        attack: str = "none",
        diagnostics: bool = True,
        drive: bool = True,
        channel: str = "vcan-sim",
    ) -> None:
        super().__init__(uri)
        if attack not in ATTACKS:
            raise ValueError(f"attack must be one of {', '.join(ATTACKS)}")
        if not 0 <= level <= 3:
            raise ValueError("level is 0 to 3")
        self.seed, self.level, self.attack, self.diagnostics, self.drive = seed, level, attack, diagnostics, drive
        self.channel = channel
        self.rng = random.Random(seed)
        self.state = VehicleState()
        self.layout = self._make_layout()
        self.padding = self.rng.choice([0x00, 0xFF, 0xAA])
        self.dynamic_dlc = self.rng.random() < 0.6
        self.now = 0.0
        self._heap: list[tuple[float, int, Callable[[], None]]] = []
        self._seq = 0
        self._out: list[Frame] = []
        self._wall0 = 0.0
        self._epoch = 0.0
        self._counters: dict[int, int] = {}
        self._sa_seed = 0
        self._sa_failures = 0
        self._session = 1
        self._pending_cf: dict[int, list[bytes]] = {}
        self._tester_step = 0
        self.listeners: list[Callable[[VehicleState], None]] = []

    # ---- setup ----------------------------------------------------------
    def _make_layout(self) -> Layout:
        lay = Layout()
        if self.level >= 2:
            used: set[int] = set()

            def pick() -> int:
                while True:
                    v = self.rng.randrange(0x100, 0x5FF)
                    if v not in used and not 0x7DF <= v <= 0x7EF:
                        used.add(v)
                        return v

            lay.speed_id, lay.rpm_id, lay.door_id, lay.turn_id, lay.temp_id = pick(), pick(), pick(), pick(), pick()
        if self.level >= 3:
            lay.speed_byte = self.rng.randrange(0, 4)
            lay.rpm_byte = self.rng.randrange(0, 5)
            lay.door_byte = self.rng.randrange(0, 6)
            lay.turn_byte = self.rng.randrange(0, 4)
            lay.temp_byte = self.rng.randrange(0, 8)
        return lay

    def open(self) -> None:
        self._wall0 = time.time()
        self._epoch = self._wall0
        self.now = 0.0
        self._heap.clear()
        self._schedule_all()

    def _at(self, t: float, fn: Callable[[], None]) -> None:
        self._seq += 1
        heapq.heappush(self._heap, (t, self._seq, fn))

    def _every(self, period: float, fn: Callable[[], None], phase: float | None = None) -> None:
        def tick() -> None:
            fn()
            jitter = self.rng.gauss(0, period * 0.01)
            self._at(self.now + max(period * 0.5, period + jitter), tick)

        self._at(self.rng.uniform(0, period) if phase is None else phase, tick)

    def _emit(self, can_id: int, data: bytes, label: str = "", extended: bool = False) -> None:
        f = Frame(
            self._epoch + self.now,
            can_id,
            bytes(data),
            extended=extended,
            channel=self.channel,
            label=label or ("R" if self.attack != "none" else ""),
        )
        self._out.append(f)
        self._observe(f, internal=True)

    def _pad(self, data: bytearray, dlc: int) -> bytes:
        if not self.dynamic_dlc:
            data = data.ljust(8, bytes([self.padding]))
            return bytes(data[:8])
        return bytes(data[:dlc])

    def _schedule_all(self) -> None:
        lay = self.layout
        self._every(0.020, self._tx_speed)
        self._every(0.010, self._tx_rpm)
        self._every(0.100, self._tx_doors)
        self._every(0.100, self._tx_turn)
        self._every(0.100, self._tx_temp)
        self._every(0.010, self._physics, phase=0.0)
        self._every(0.5, self._blink, phase=0.25)
        if self.level >= 1:
            self._every(0.020, lambda: self._tx_counter_crc(0x1A0))
            self._every(0.040, lambda: self._tx_counter_xor(0x2C4))
            self._every(0.050, lambda: self._tx_counter_sum(0x3D1))
            reserved = {lay.speed_id, lay.rpm_id, lay.door_id, lay.turn_id, lay.temp_id, 0x1A0, 0x2C4, 0x3D1}
            for _ in range(24):
                cid = self.rng.randrange(0x050, 0x6FF)
                if cid in reserved or 0x7DF <= cid <= 0x7EF or 0x737 <= cid <= 0x73F:
                    continue
                reserved.add(cid)
                period = self.rng.choice([0.010, 0.020, 0.020, 0.040, 0.050, 0.100, 0.100, 0.200, 0.500, 1.0])
                dlc = self.rng.choice([2, 3, 4, 5, 6, 7, 8, 8, 8]) if self.dynamic_dlc else 8
                self._every(period, self._noise_message(cid, dlc))
        if self.diagnostics:
            self._every(0.75, self._tester, phase=0.7)
        if self.attack != "none":
            self._every(3.0, self._attack_burst, phase=2.0)
        if self.drive:
            self._every(1.0, self._script, phase=0.0)

    # ---- physics and scenario --------------------------------------------
    def _physics(self) -> None:
        s = self.state
        if s.accelerating is None and self.drive:
            # A repeating 60 s drive: accelerate, cruise, slow down, stop.
            t = self.now % 60
            target = 0 if t < 4 else 85 * math.sin(math.pi * min(1.0, (t - 4) / 50)) ** 0.7 if t < 54 else 0
        elif s.accelerating:
            target = 240
        else:
            target = 0
        step = 0.35 if target > s.speed else 0.5
        s.speed = max(0.0, min(240.0, s.speed + max(-step, min(step, target - s.speed))))
        gear_ratio = 70 if s.speed < 20 else 45 if s.speed < 40 else 33 if s.speed < 70 else 27
        s.rpm = max(780.0, min(7500.0, s.speed * gear_ratio + 780 + self.rng.gauss(0, 6)))
        s.throttle = max(0.0, min(100.0, (target - s.speed) * 4 + 8))
        s.coolant = min(90.0, s.coolant + 0.004)
        s.odometer += s.speed / 3600 * 0.01

    def _blink(self) -> None:
        self.state.blink = not self.state.blink

    def _script(self) -> None:
        if self.state.accelerating is not None:
            return
        t = int(self.now) % 60
        if t == 6:
            self.state.doors_locked = 0b0000
        elif t == 12:
            self.state.doors_locked = 0b1111
        elif t == 30:
            self.state.doors_locked = 0b0001
        elif t == 33:
            self.state.doors_locked = 0b1111
        self.state.turn_left = 15 <= t < 20
        self.state.turn_right = 40 <= t < 44
        self._notify()

    def _notify(self) -> None:
        for cb in list(self.listeners):
            try:
                cb(self.state)
            except Exception:
                pass

    # ---- target messages ----------------------------------------------------
    def _displayed_speed(self) -> float:
        return (
            self.state.extra.get("spoof_speed", self.state.speed)
            if self.now < self.state.spoofed_speed_until
            else self.state.speed
        )

    def _tx_speed(self) -> None:
        lay = self.layout
        d = bytearray([0x00, 0x00, 0x00, 0, 0, 0x00, 0x00, 0x00])
        raw = int(self.state.speed * 100) & 0xFFFF
        d[lay.speed_byte : lay.speed_byte + 2] = raw.to_bytes(2, "big")
        self._emit(lay.speed_id, self._pad(d, 5))

    def _tx_rpm(self) -> None:
        lay = self.layout
        d = bytearray([0x00, 0, 0, 0x35, 0x00, 0x38, 0x00, 0x00])
        d[lay.rpm_byte : lay.rpm_byte + 2] = (int(self.state.rpm * 4) & 0xFFFF).to_bytes(2, "big")
        self._emit(lay.rpm_id, bytes(d))

    def _tx_doors(self) -> None:
        lay = self.layout
        d = bytearray([0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        d[lay.door_byte] = 0x80 | (self.state.doors_locked & 0x0F)
        self._emit(lay.door_id, self._pad(d, 6))

    def _tx_turn(self) -> None:
        lay = self.layout
        d = bytearray([0x00, 0x00, 0x00, 0x00])
        on = self.state.blink
        d[lay.turn_byte] = (1 if self.state.turn_left and on else 0) | (2 if self.state.turn_right and on else 0)
        self._emit(lay.turn_id, self._pad(d, 4))

    def _tx_temp(self) -> None:
        lay = self.layout
        d = bytearray([0x5D, 0, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00])
        d[lay.temp_byte] = int(self.state.coolant + 40) & 0xFF
        self._emit(lay.temp_id, bytes(d))

    def _tx_counter_crc(self, cid: int) -> None:
        c = self._counters[cid] = (self._counters.get(cid, 0) + 1) & 0xF
        body = bytearray([int(self.state.throttle * 2.55) & 0xFF, 0x00, 0x12, 0x34, 0x00, 0x00, c])
        self._emit(cid, bytes(body) + bytes([crc8_j1850(bytes(body))]))

    def _tx_counter_xor(self, cid: int) -> None:
        c = self._counters[cid] = (self._counters.get(cid, 0) + 1) & 0xFF
        body = bytearray([c, 0x10, int(self.state.rpm) >> 8 & 0xFF, 0x00, 0x7F])
        self._emit(cid, bytes(body) + bytes([xor8(bytes(body))]))

    def _tx_counter_sum(self, cid: int) -> None:
        c = self._counters[cid] = (self._counters.get(cid, 0) + 1) & 0x3
        body = bytearray([0x01, c << 6 | 0x05, int(self.state.coolant) & 0xFF])
        self._emit(cid, bytes(body) + bytes([sum8(bytes(body))]))

    def _noise_message(self, cid: int, dlc: int) -> Callable[[], None]:
        rng = random.Random(self.seed * 7919 + cid)
        base = bytearray(rng.randrange(256) for _ in range(8))
        behaviour = rng.choice(["constant", "constant", "drift", "toggle", "counter"])
        byte = rng.randrange(dlc)
        state = {"v": base[byte]}

        def tx() -> None:
            d = bytearray(base)
            if behaviour == "drift":
                state["v"] = max(0, min(255, state["v"] + self.rng.choice([-1, 0, 0, 1])))
                d[byte] = state["v"]
            elif behaviour == "toggle":
                d[byte] = base[byte] ^ (0x04 if int(self.now * 2) % 2 else 0)
            elif behaviour == "counter":
                state["v"] = (state["v"] + 1) & 0xFF
                d[byte] = state["v"]
            self._emit(cid, self._pad(d, dlc))

        return tx

    # ---- diagnostics ----------------------------------------------------------
    def _send_isotp(self, cid: int, payload: bytes, fc_from: int | None = None, delay: float = 0.004) -> None:
        """Queue an ISO-TP message; multi-frame messages wait for a flow control from `fc_from` (or proceed if none)."""
        pad = bytes([self.padding]) if not self.dynamic_dlc else b"\x55"
        if len(payload) <= 7:
            frame = (bytes([len(payload)]) + payload).ljust(8, pad)
            self._at(self.now + delay, lambda: self._emit(cid, frame))
            return
        first = bytes([0x10 | (len(payload) >> 8), len(payload) & 0xFF]) + payload[:6]
        rest = payload[6:]
        cfs = [bytes([0x20 | ((k + 1) & 0xF)]) + rest[7 * k : 7 * k + 7] for k in range((len(rest) + 6) // 7)]
        cfs = [c.ljust(8, pad) for c in cfs]
        self._at(self.now + delay, lambda: self._emit(cid, first))
        self._pending_cf[cid] = cfs
        if fc_from is None:
            self._at(self.now + delay + 0.002, lambda: self._flush_cf(cid))

    def _flush_cf(self, cid: int) -> None:
        cfs = self._pending_cf.pop(cid, [])
        for k, c in enumerate(cfs):
            self._at(self.now + 0.001 * (k + 1), functools.partial(self._emit, cid, c))

    def _tester(self) -> None:
        """The scripted scan tool: a rotating list of OBD and UDS requests (the traffic a dealer tool would generate)."""
        steps: list[tuple[int, bytes]] = [
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7DF, bytes([0x01, 0x0D])),
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7DF, bytes([0x09, 0x02])),
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7DF, bytes([0x03])),
            (0x7DF, bytes([0x01, 0x05])),
            (0x7E0, bytes([0x10, 0x03])),
            (0x7E0, bytes([0x27, 0x01])),
            (0x7E0, b"KEY"),
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7E0, bytes([0x22, 0xF1, 0x90])),
            (0x7DF, bytes([0x01, 0x0D])),
            (0x7E0, bytes([0x3E, 0x00])),
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7DF, bytes([0x11, 0x01])),
            (0x737, bytes([0x22, 0xF1, 0x8C])),
            (0x7DF, bytes([0x01, 0x0C])),
            (0x7E0, bytes([0x10, 0x01])),
        ]
        cid, req = steps[self._tester_step % len(steps)]
        self._tester_step += 1
        if req == b"KEY":
            key = sa_key(self._sa_seed)
            if self.rng.random() < 0.25:
                key ^= 0x00010000  # the tester sometimes gets it wrong
            req = bytes([0x27, 0x02]) + key.to_bytes(4, "big")
        self._send_isotp(cid, req, delay=0.0)

    def _observe(self, f: Frame, internal: bool) -> None:
        """Every ECU sees every frame: answer diagnostic requests, send flow control, and let the cluster obey commands."""
        cid, d = f.arbitration_id, f.data
        if not d or f.extended:
            return
        lay = self.layout
        if not internal:
            if cid == lay.door_id and len(d) > lay.door_byte:
                self.state.doors_locked = d[lay.door_byte] & 0x0F
                self._notify()
            elif cid == lay.speed_id and len(d) >= lay.speed_byte + 2:
                self.state.extra["spoof_speed"] = int.from_bytes(d[lay.speed_byte : lay.speed_byte + 2], "big") / 100
                self.state.spoofed_speed_until = self.now + 0.1
            elif cid == lay.turn_id and len(d) > lay.turn_byte:
                self.state.turn_left, self.state.turn_right = bool(d[lay.turn_byte] & 1), bool(d[lay.turn_byte] & 2)
                self._notify()
        pci = d[0] >> 4
        if pci == 3 and cid in (0x7E0, 0x737):
            peer = 0x7E8 if cid == 0x7E0 else 0x73F
            if peer in self._pending_cf:
                self._flush_cf(peer)
            return
        if pci == 1 and cid in (0x7E8, 0x73F, 0x7E0, 0x737):
            fc_id = {0x7E8: 0x7E0, 0x73F: 0x737, 0x7E0: 0x7E8, 0x737: 0x73F}[cid]
            self._at(self.now + 0.002, lambda: self._emit(fc_id, bytes([0x30, 0x00, 0x00]).ljust(8, b"\x00")))
            return
        if pci != 0 or len(d) < 2 or cid not in (0x7DF, 0x7E0, 0x737):
            return
        req = d[1 : 1 + (d[0] & 0xF)]
        if not req:
            return
        resp_id = 0x73F if cid == 0x737 else 0x7E8
        resp = self._answer(req, body=cid == 0x737)
        if resp is not None:
            self._send_isotp(
                resp_id, resp, fc_from=0x7E0 if resp_id == 0x7E8 else 0x737, delay=0.003 + self.rng.random() * 0.006
            )

    # Data identifiers each ECU answers (0x22). Undocumented ones a scanner should be able to discover.
    DIDS_MAIN = {0xF190: VIN, 0xF18C: SERIAL, 0xF195: "SW-2.4.1", 0xF187: "12507892-AA", 0xF191: "HW-1.0"}
    DIDS_BODY = {0xF18C: SERIAL, 0xF190: VIN, 0x0102: "BCM-OEM-7731"}
    SERVICES_MAIN = frozenset({0x10, 0x11, 0x14, 0x19, 0x22, 0x27, 0x2E, 0x31, 0x3E, 0x85})
    SERVICES_BODY = frozenset({0x10, 0x22, 0x3E})

    def _answer(self, req: bytes, body: bool) -> bytes | None:
        """Respond like a real ECU: an unsupported service gets serviceNotSupported (0x11); a supported service with a
        bad argument gets a different NRC (0x13/0x31), which is what makes undocumented services and DIDs discoverable."""
        s = req[0]
        st = self.state
        dids = self.DIDS_BODY if body else self.DIDS_MAIN
        supported = self.SERVICES_BODY if body else self.SERVICES_MAIN
        if body:
            if s not in supported:
                return bytes([0x7F, s, 0x11])
            if s == 0x22:
                if len(req) < 3:
                    return bytes([0x7F, s, 0x13])  # incorrectMessageLengthOrInvalidFormat
                did = int.from_bytes(req[1:3], "big")
                return b"\x62" + req[1:3] + dids[did].encode() if did in dids else bytes([0x7F, s, 0x31])
            if s == 0x3E:
                return b"\x7e\x00"
            if s == 0x10:
                return bytes([0x50, req[1] if len(req) > 1 else 1, 0x00, 0x32, 0x01, 0xF4])
            return bytes([0x7F, s, 0x22])
        # OBD-II functional/physical services (0x01-0x0A) are always answered on this ECU.
        if s == 0x01 and len(req) >= 2:
            pid = req[1]
            values = {
                0x0C: int(st.rpm * 4).to_bytes(2, "big"),
                0x0D: bytes([min(255, int(st.speed))]),
                0x05: bytes([int(st.coolant + 40)]),
                0x00: bytes([0x18, 0x18, 0x00, 0x00]),
                0x11: bytes([int(st.throttle * 2.55)]),
            }
            if pid in values:
                return bytes([0x41, pid]) + values[pid]
            return None
        if s == 0x09 and len(req) >= 2 and req[1] == 0x02:
            return b"\x49\x02\x01" + VIN.encode()
        if s == 0x03:
            return b"\x43" + DTCS
        if s < 0x10:
            return None
        # UDS services on the main ECU.
        if s not in supported:
            return bytes([0x7F, s, 0x11])
        if s == 0x10:
            self._session = req[1] if len(req) > 1 else 1
            return bytes([0x50, self._session, 0x00, 0x32, 0x01, 0xF4])
        if s == 0x27 and len(req) >= 2:
            if req[1] == 0x01:
                if self._session != 0x03:
                    return bytes([0x7F, 0x27, 0x22])
                self._sa_seed = self.rng.getrandbits(32) | 1
                return b"\x67\x01" + self._sa_seed.to_bytes(4, "big")
            if req[1] == 0x02 and len(req) >= 6:
                if int.from_bytes(req[2:6], "big") == sa_key(self._sa_seed):
                    self._sa_failures = 0
                    return b"\x67\x02"
                self._sa_failures += 1
                return bytes([0x7F, 0x27, 0x36 if self._sa_failures >= 3 else 0x35])
            return bytes([0x7F, 0x27, 0x13])
        if s == 0x22:
            if len(req) < 3:
                return bytes([0x7F, s, 0x13])
            did = int.from_bytes(req[1:3], "big")
            return b"\x62" + req[1:3] + dids[did].encode() if did in dids else bytes([0x7F, s, 0x31])
        if s == 0x3E:
            return b"\x7e\x00"
        if s == 0x11:
            return bytes([0x7F, 0x11, 0x22])  # ECUReset supported but conditions not correct (engine running)
        # a supported service we did not special-case: conditionsNotCorrect, not serviceNotSupported
        return bytes([0x7F, s, 0x22])
        if s == 0x09 and len(req) >= 2 and req[1] == 0x02:
            return b"\x49\x02\x01" + VIN.encode()
        if s == 0x03:
            return b"\x43" + DTCS
        if s == 0x10 and len(req) >= 2:
            self._session = req[1]
            return bytes([0x50, req[1], 0x00, 0x32, 0x01, 0xF4])
        if s == 0x27 and len(req) >= 2:
            if req[1] == 0x01:
                if self._session != 0x03:
                    return bytes([0x7F, 0x27, 0x22])
                self._sa_seed = self.rng.getrandbits(32) | 1
                return b"\x67\x01" + self._sa_seed.to_bytes(4, "big")
            if req[1] == 0x02 and len(req) >= 6:
                if int.from_bytes(req[2:6], "big") == sa_key(self._sa_seed):
                    self._sa_failures = 0
                    return b"\x67\x02"
                self._sa_failures += 1
                return bytes([0x7F, 0x27, 0x36 if self._sa_failures >= 3 else 0x35])
        if s == 0x22 and req[1:3] == b"\xf1\x90":
            return b"\x62\xf1\x90" + VIN.encode()
        if s == 0x3E:
            return b"\x7e\x00"
        if s == 0x11:
            return bytes([0x7F, 0x11, 0x11])
        if s >= 0x10:
            return bytes([0x7F, s, 0x11])
        return None

    # ---- attacks (labelled ground truth for IDS evaluation) -------------------
    def _attack_burst(self) -> None:
        lay = self.layout
        if self.attack == "injection":
            for k in range(25):
                d = bytearray(8)
                d[lay.speed_byte : lay.speed_byte + 2] = (22000).to_bytes(2, "big")
                frame = self._pad(d, 5)
                self._at(self.now + k * 0.004, functools.partial(self._emit, lay.speed_id, frame, label="T"))
        elif self.attack == "dos":
            for k in range(200):
                self._at(self.now + k * 0.0003, lambda: self._emit(0x000, bytes(8), label="T"))
        elif self.attack == "fuzzy":
            for k in range(60):
                cid = self.rng.randrange(0x7FF)
                data = bytes(self.rng.randrange(256) for _ in range(8))
                self._at(self.now + k * 0.0015, functools.partial(self._emit, cid, data, label="T"))

    # ---- driving the clock ----------------------------------------------------
    def advance(self, until: float) -> list[Frame]:
        """Run the virtual clock up to `until` seconds after open and return the frames produced."""
        while self._heap and self._heap[0][0] <= until:
            t, _, fn = heapq.heappop(self._heap)
            self.now = t
            fn()
        self.now = max(self.now, until)
        out, self._out = self._out, []
        return out

    def generate(self, seconds: float) -> list[Frame]:
        if not self._heap:
            self.open()
        return self.advance(self.now + seconds)

    def read(self, timeout: float) -> list[Frame]:
        time.sleep(min(timeout, 0.01))
        return self.advance(time.time() - self._wall0)

    def send(self, frame: Frame) -> None:
        """Put a frame on the virtual bus: it is captured as transmitted and every virtual ECU reacts to it."""
        f = Frame(
            self._epoch + self.now,
            frame.arbitration_id,
            frame.data,
            extended=frame.extended,
            remote=frame.remote,
            fd=frame.fd,
            brs=frame.brs,
            channel=self.channel,
            tx=True,
            dlc=frame.dlc,
            label=frame.label,
        )
        self._out.append(f)
        self._observe(f, internal=False)

    def control(self, name: str, value) -> None:
        """ICSim-style controls for the GUI panel: accelerate, doors, turn_left, turn_right, auto."""
        s = self.state
        if name == "accelerate":
            s.accelerating = bool(value)
        elif name == "auto":
            s.accelerating = None
        elif name == "doors":
            s.doors_locked = int(value) & 0x0F
        elif name in ("turn_left", "turn_right"):
            setattr(s, name, bool(value))
        self._notify()

    def answer_key(self) -> dict:
        """The ground truth, for checking your reverse engineering."""
        lay = self.layout
        return {
            "speed": {
                "id": f"0x{lay.speed_id:03X}",
                "bytes": [lay.speed_byte, lay.speed_byte + 1],
                "encoding": "big-endian, km/h x 100",
            },
            "rpm": {
                "id": f"0x{lay.rpm_id:03X}",
                "bytes": [lay.rpm_byte, lay.rpm_byte + 1],
                "encoding": "big-endian, rpm x 4",
            },
            "doors": {
                "id": f"0x{lay.door_id:03X}",
                "byte": lay.door_byte,
                "encoding": "bit0 driver .. bit3 rear right, 1 = locked",
            },
            "turn": {"id": f"0x{lay.turn_id:03X}", "byte": lay.turn_byte, "encoding": "bit0 left, bit1 right"},
            "coolant": {"id": f"0x{lay.temp_id:03X}", "byte": lay.temp_byte, "encoding": "degC + 40"},
            "checksummed": {
                "0x1A0": "byte7 CRC-8 SAE J1850 of bytes 0-6, counter byte 6 low nibble",
                "0x2C4": "byte5 XOR, counter byte 0",
                "0x3D1": "byte3 sum, counter byte1 bits 6-7",
            },
            "diagnostics": {
                "obd": "0x7DF/0x7E0 -> 0x7E8",
                "undocumented_pair": "0x737 -> 0x73F",
                "security_access": "key = rotl32(seed, 7) ^ 0x5A5AA5A5",
            },
            "padding": f"0x{self.padding:02X}" if not self.dynamic_dlc else "dynamic DLC",
        }
