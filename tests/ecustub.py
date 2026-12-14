"""A deterministic in-process ECU for scanner tests: it answers diagnostic requests synchronously, with no wall clock.

Unlike the VehicleSimulator (whose responses are scheduled against real time), this returns answers immediately on read,
so discovery tests are fast and give the same result on every machine, including slow CI runners.
"""

from __future__ import annotations

import random
from collections.abc import Callable

from arbiter.core.frame import Frame
from arbiter.core.sources.base import Source

Answer = Callable[[bytes], bytes | None]


class EcuStub(Source):
    kind, virtual, can_send = "ecustub", True, True

    def __init__(self, ecus: dict[int, tuple[int, Answer]], noise_ids: list[int] | None = None, seed: int = 0) -> None:
        super().__init__("ecustub:")
        self.ecus = ecus  # request_id -> (response_id, answer_fn)
        self.noise_ids = noise_ids or []
        self.rng = random.Random(seed)
        self.queue: list[Frame] = []
        self.pending: dict[int, list[bytes]] = {}  # response_id -> remaining consecutive frames
        self.t = 0.0

    def read(self, timeout: float) -> list[Frame]:
        self.t += 0.001
        out = self.queue
        self.queue = []
        for nid in self.noise_ids:  # a busy bus: emit a background frame per read
            out.append(Frame(self.t, nid, bytes(self.rng.randrange(256) for _ in range(8)), channel=self.channel))
        return out

    def send(self, frame: Frame) -> None:
        d = frame.data
        if not d:
            return
        pci = d[0] >> 4
        rid = frame.arbitration_id
        if pci == 3:  # flow control from the scanner: release the rest of a multi-frame answer
            for resp_id, cfs in list(self.pending.items()):
                for i, cf in enumerate(cfs):
                    self.queue.append(Frame(self.t, resp_id, cf, channel=self.channel))
                    _ = i
                del self.pending[resp_id]
            return
        if pci != 0 or rid not in self.ecus:
            return
        length = d[0] & 0xF
        req = bytes(d[1 : 1 + length])
        resp_id, answer = self.ecus[rid]
        resp = answer(req)
        if resp is None:
            return
        if len(resp) <= 7:
            self.queue.append(
                Frame(self.t, resp_id, (bytes([len(resp)]) + resp).ljust(8, b"\x00"), channel=self.channel)
            )
        else:
            first = bytes([0x10 | (len(resp) >> 8), len(resp) & 0xFF]) + resp[:6]
            rest = resp[6:]
            cfs = [
                (bytes([0x20 | ((k + 1) & 0xF)]) + rest[7 * k : 7 * k + 7]).ljust(8, b"\x00")
                for k in range((len(rest) + 6) // 7)
            ]
            self.queue.append(Frame(self.t, resp_id, first, channel=self.channel))
            self.pending[resp_id] = cfs


def answer_main(req: bytes) -> bytes | None:
    """A main ECU: services 0x10/0x22/0x3E supported, DIDs F190/F195/F187, everything else serviceNotSupported."""
    s = req[0]
    dids = {0xF190: b"1G1ZT53826F109149", 0xF195: b"SW-2.4.1", 0xF187: b"12507892-AA"}
    if s == 0x3E:
        return b"\x7e\x00"
    if s == 0x10:
        return bytes([0x50, req[1] if len(req) > 1 else 1, 0x00, 0x32, 0x01, 0xF4])
    if s == 0x22:
        if len(req) < 3:
            return bytes([0x7F, s, 0x13])
        did = int.from_bytes(req[1:3], "big")
        return b"\x62" + req[1:3] + dids[did] if did in dids else bytes([0x7F, s, 0x31])
    if s in (0x11, 0x14, 0x19, 0x27, 0x85, 0x2E):  # supported but not exercised here
        return bytes([0x7F, s, 0x22])
    return bytes([0x7F, s, 0x11])


def answer_body(req: bytes) -> bytes | None:
    s = req[0]
    dids = {0x0102: b"BCM-OEM-7731", 0xF18C: b"AB12345678CDEF"}
    if s == 0x3E:
        return b"\x7e\x00"
    if s == 0x10:
        return bytes([0x50, req[1] if len(req) > 1 else 1])
    if s == 0x22:
        if len(req) < 3:
            return bytes([0x7F, s, 0x13])
        did = int.from_bytes(req[1:3], "big")
        return b"\x62" + req[1:3] + dids[did] if did in dids else bytes([0x7F, s, 0x31])
    return bytes([0x7F, s, 0x11])


def three_ecu_bus(noise: bool = False, seed: int = 0) -> EcuStub:
    ecus = {0x7E0: (0x7E8, answer_main), 0x7DF: (0x7E8, answer_main), 0x737: (0x73F, answer_body)}
    noise_ids = [0x1A0, 0x244, 0x380, 0x110] if noise else []
    return EcuStub(ecus, noise_ids, seed)
