"""Active diagnostic discovery: find ECUs and their undocumented UDS services, subfunctions and data identifiers.

This is the CaringCaribou workflow from Chapter 4 of The Car Hacker's Handbook, as a guarded tool. It transmits, so it
carries the same safety model as replay: it does nothing until armed, a physical bus needs explicit confirmation, every
request is rate-capped, and a scan can be stopped at any time. Against the built-in virtual vehicle it needs no hardware.

How discovery tells "supported" from "not supported": a real ECU answers an unsupported service with negative response
code 0x11 (serviceNotSupported) and a supported service given a bad argument with a different code (0x13, 0x31, ...). So a
service is reported supported when it answers at all with anything other than serviceNotSupported.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

from .dissect.tables import DIDS, NRC, UDS_SERVICES
from .frame import CAN_EFF_MASK, Frame
from .sources import Source

NRC_SERVICE_NOT_SUPPORTED = 0x11
NRC_SUBFUNCTION_NOT_SUPPORTED = 0x12
NRC_RESPONSE_PENDING = 0x78
# Probing these services can change ECU or vehicle state, so discovery never sends them unless asked to include them.
WRITE_SERVICES = frozenset({0x2E, 0x2F, 0x31, 0x34, 0x35, 0x36, 0x37, 0x3D, 0x11, 0x14, 0x28, 0x85, 0x27})


class ScanError(RuntimeError):
    pass


@dataclass
class Responder:
    """An ECU that answered during discovery."""

    request_id: int
    response_id: int
    extended: bool
    probe: str  # what it answered (e.g. "DiagnosticSessionControl")

    def to_dict(self) -> dict:
        return {
            "request_id": f"0x{self.request_id:X}",
            "response_id": f"0x{self.response_id:X}",
            "extended": self.extended,
            "found_with": self.probe,
        }


@dataclass
class ServiceResult:
    service: int
    name: str
    supported: bool
    response: str  # "positive", "negative:<name>", or "no response"
    raw: str = ""

    def to_dict(self) -> dict:
        return {
            "service": f"0x{self.service:02X}",
            "name": self.name,
            "supported": self.supported,
            "response": self.response,
            "raw": self.raw,
        }


@dataclass
class DidResult:
    did: int
    name: str
    value_hex: str
    text: str

    def to_dict(self) -> dict:
        return {"did": f"0x{self.did:04X}", "name": self.name, "value": self.value_hex, "text": self.text}


@dataclass
class ScanProgress:
    phase: str = ""
    done: int = 0
    total: int = 0
    found: int = 0

    @property
    def fraction(self) -> float:
        return self.done / self.total if self.total else 0.0


@dataclass
class ScanConfig:
    rate: float = 80.0  # requests per second
    timeout: float = 0.1  # seconds to wait for each response
    extended: bool = False  # 29-bit addressing
    include_write_services: bool = False  # probe state-changing services during service discovery


def nrc_name(code: int) -> str:
    return NRC.get(code, (f"0x{code:02X}", ""))[0]


def _is_uds_reply(data: bytes, service: int) -> bool:
    """A reply to `service`: either its positive response, or a negative response that names it."""
    if not data:
        return False
    if data[0] == service + 0x40:
        return True
    return data[0] == 0x7F and len(data) >= 2 and data[1] == service


def _ascii(data: bytes) -> str:
    return "".join(chr(c) if 32 <= c < 127 else "." for c in data)


class DiagnosticScanner:
    """Drives an open source. One scanner, one source; call arm() before any method that transmits."""

    def __init__(self, source: Source, config: ScanConfig | None = None, confirm_physical: bool = False) -> None:
        if not source.can_send:
            raise ScanError(f"{source.describe()} cannot transmit (listen-only or read-only source)")
        if not source.virtual and not confirm_physical:
            raise ScanError(f"{source.describe()} is a physical bus; confirm physical scanning explicitly to continue")
        self.source = source
        self.config = config or ScanConfig()
        self._armed = False
        self._stop = threading.Event()
        self._min_gap = 1.0 / max(1.0, self.config.rate)
        self._last_send = 0.0

    def arm(self) -> DiagnosticScanner:
        self._armed = True
        self._stop.clear()
        return self

    def stop(self) -> None:
        self._stop.set()

    @property
    def stopped(self) -> bool:
        return self._stop.is_set()

    # ---- transport -------------------------------------------------------------
    def _single_frame(self, req_id: int, payload: bytes) -> Frame:
        if len(payload) > 7:
            raise ScanError("discovery sends only single-frame requests (<= 7 bytes)")
        data = bytes([len(payload)]) + payload
        return Frame(0.0, req_id, data.ljust(8, b"\x00"), extended=self.config.extended)

    def _flow_control(self, req_id: int) -> Frame:
        return Frame(0.0, req_id, bytes([0x30, 0x00, 0x00]).ljust(8, b"\x00"), extended=self.config.extended)

    def _pace(self) -> None:
        gap = self._min_gap - (time.perf_counter() - self._last_send)
        if gap > 0:
            self._stop.wait(gap)
        self._last_send = time.perf_counter()

    def request(self, req_id: int, payload: bytes) -> dict[int, bytes]:
        """Send one UDS request and collect reassembled responses within the timeout. Returns {response_id: payload}."""
        if not self._armed:
            raise ScanError("scanner is not armed")
        # discard anything already queued so a response is not mis-attributed to this request
        try:
            self.source.read(0.0)
        except Exception:
            pass
        self._pace()
        if self._stop.is_set():
            return {}
        self.source.send(self._single_frame(req_id, payload))
        deadline = time.perf_counter() + self.config.timeout
        pending: dict[int, dict] = {}
        done: dict[int, bytes] = {}
        while time.perf_counter() < deadline and not self._stop.is_set():
            for f in self.source.read(0.01):
                if f.tx or f.error or f.remote or not f.data:
                    continue
                if f.arbitration_id == req_id and not self.config.extended:
                    continue
                self._consume(req_id, f, pending, done, deadline)
        return done

    def _consume(self, req_id: int, f: Frame, pending: dict, done: dict, deadline: float) -> None:
        d = f.data
        pci = d[0] >> 4
        rid = f.arbitration_id
        if pci == 0:  # single frame
            length = d[0] & 0xF
            if 0 < length <= 7:
                done[rid] = bytes(d[1 : 1 + length])
        elif pci == 1:  # first frame of a multi-frame response: ask for the rest
            total = ((d[0] & 0xF) << 8) | d[1]
            pending[rid] = {"total": total, "buf": bytearray(d[2:8]), "sn": 1}
            self.source.send(self._flow_control(req_id))
        elif pci == 2 and rid in pending:  # consecutive frame
            p = pending[rid]
            p["buf"] += d[1:8]
            if len(p["buf"]) >= p["total"]:
                done[rid] = bytes(p["buf"][: p["total"]])
                del pending[rid]

    def _settled_request(self, req_id: int, payload: bytes) -> dict[int, bytes]:
        """Like request, but waits out response-pending (NRC 0x78) replies until the ECU gives its real answer."""
        for _ in range(20):
            resp = self.request(req_id, payload)
            if not resp:
                return resp
            pend = [r for r, p in resp.items() if len(p) >= 3 and p[0] == 0x7F and p[2] == NRC_RESPONSE_PENDING]
            if not pend:
                return resp
            if self._stop.is_set():
                return resp
        return resp

    # ---- discovery -------------------------------------------------------------
    def discover_ecus(
        self,
        ids: Iterable[int],
        probe: bytes = b"\x3e\x00",
        progress: Callable[[ScanProgress], None] | None = None,
    ) -> list[Responder]:
        """Send a harmless request (default TesterPresent) to each arbitration id and record which ids answer."""
        ids = list(ids)
        prog = ScanProgress("ecu discovery", 0, len(ids))
        found: list[Responder] = []
        name = UDS_SERVICES.get(probe[0], ("request", ""))[0]
        want_pos = probe[0] + 0x40
        for req_id in ids:
            if self._stop.is_set():
                break
            prog.done += 1
            candidates = {
                rid: data for rid, data in self.request(req_id, probe).items() if _is_uds_reply(data, probe[0])
            }
            for rid, data in candidates.items():
                # Confirm: a genuine ECU answers again. This rejects a background frame that happened to look like a reply.
                confirm = self.request(req_id, probe)
                if _is_uds_reply(confirm.get(rid, b""), probe[0]):
                    kind = "positive" if data[0] == want_pos else nrc_name(data[2]) if len(data) >= 3 else "negative"
                    found.append(Responder(req_id, rid, self.config.extended, f"{name} ({kind})"))
                    prog.found += 1
            if progress:
                progress(prog)
        # keep one responder per request id
        seen: set[int] = set()
        unique = []
        for r in found:
            if r.request_id not in seen:
                seen.add(r.request_id)
                unique.append(r)
        return unique

    def discover_services(
        self,
        responder: Responder,
        services: Iterable[int] | None = None,
        progress: Callable[[ScanProgress], None] | None = None,
    ) -> list[ServiceResult]:
        """Probe each UDS service on one responder. State-changing services are skipped unless include_write_services is set."""
        svc_ids = list(services) if services is not None else list(range(0x10, 0x3F)) + [0x83, 0x84, 0x85, 0x86, 0x87]
        if not self.config.include_write_services and services is None:
            svc_ids = [s for s in svc_ids if s not in WRITE_SERVICES]
        prog = ScanProgress("service discovery", 0, len(svc_ids))
        out: list[ServiceResult] = []
        for sid in svc_ids:
            if self._stop.is_set():
                break
            prog.done += 1
            payload = bytes([sid, 0x00]) if sid in _NEEDS_SUBFUNCTION else bytes([sid])
            resp = self._settled_request(responder.request_id, payload)
            data = resp.get(responder.response_id) or (next(iter(resp.values()), b""))
            name = UDS_SERVICES.get(sid, (f"Unknown 0x{sid:02X}", ""))[0]
            if not data:
                continue
            if data[0] == 0x7F and len(data) >= 3:
                code = data[2]
                if code == NRC_SERVICE_NOT_SUPPORTED:
                    continue  # genuinely unsupported
                out.append(ServiceResult(sid, name, True, f"negative:{nrc_name(code)}", data.hex()))
            elif data[0] == sid + 0x40:
                out.append(ServiceResult(sid, name, True, "positive", data.hex()))
            if progress:
                prog.found = len(out)
                progress(prog)
        return out

    def discover_dids(
        self,
        responder: Responder,
        start: int = 0xF180,
        end: int = 0xF1FF,
        progress: Callable[[ScanProgress], None] | None = None,
    ) -> list[DidResult]:
        """Enumerate ReadDataByIdentifier (0x22) over a range and record identifiers the ECU returns data for."""
        if not 0 <= start <= end <= 0xFFFF:
            raise ScanError("DID range must be within 0x0000-0xFFFF")
        prog = ScanProgress("DID discovery", 0, end - start + 1)
        out: list[DidResult] = []
        for did in range(start, end + 1):
            if self._stop.is_set():
                break
            prog.done += 1
            resp = self._settled_request(responder.request_id, bytes([0x22, did >> 8, did & 0xFF]))
            data = resp.get(responder.response_id) or next(iter(resp.values()), b"")
            if len(data) >= 3 and data[0] == 0x62 and (data[1] << 8 | data[2]) == did:
                value = data[3:]
                out.append(DidResult(did, DIDS.get(did, "manufacturer specific"), value.hex(), _ascii(value)))
                prog.found = len(out)
            if progress and did % 16 == 0:
                progress(prog)
        if progress:
            progress(prog)
        return out

    def discover_sessions(self, responder: Responder) -> list[int]:
        """Which diagnostic sessions (0x10) the ECU will enter."""
        out = []
        for session in range(0x01, 0x08):
            if self._stop.is_set():
                break
            resp = self._settled_request(responder.request_id, bytes([0x10, session]))
            data = resp.get(responder.response_id) or next(iter(resp.values()), b"")
            if data and data[0] == 0x50:
                out.append(session)
        # restore the default session so the ECU is left as we found it
        self.request(responder.request_id, bytes([0x10, 0x01]))
        return out


_NEEDS_SUBFUNCTION = frozenset({0x10, 0x11, 0x27, 0x28, 0x31, 0x3E, 0x83, 0x85, 0x86, 0x87, 0x19})


def id_range(text: str) -> Iterator[int]:
    """Parse an id range like '7E0-7EF' or '700-7FF' or a single id, in hex."""
    text = text.strip().lower().removeprefix("0x")
    if "-" in text:
        lo, hi = text.split("-", 1)
        a, b = int(lo, 16), int(hi.removeprefix("0x"), 16)
        if a > b or b > CAN_EFF_MASK:
            raise ScanError(f"bad id range {text!r}")
        return iter(range(a, b + 1))
    return iter([int(text, 16)])


DEFAULT_11BIT_RANGE = range(0x700, 0x7F8)
DEFAULT_29BIT_RANGE = range(0x18DA00F1, 0x18DAFFF1 + 1, 0x100)


@dataclass
class ScanReport:
    responders: list[Responder] = field(default_factory=list)
    services: dict[int, list[ServiceResult]] = field(default_factory=dict)
    dids: dict[int, list[DidResult]] = field(default_factory=dict)
    sessions: dict[int, list[int]] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "responders": [r.to_dict() for r in self.responders],
            "services": {f"0x{k:X}": [s.to_dict() for s in v] for k, v in self.services.items()},
            "data_identifiers": {f"0x{k:X}": [d.to_dict() for d in v] for k, v in self.dids.items()},
            "sessions": {f"0x{k:X}": [f"0x{s:02X}" for s in v] for k, v in self.sessions.items()},
        }


def full_scan(
    scanner: DiagnosticScanner,
    ids: Iterable[int] | None = None,
    did_range: tuple[int, int] = (0xF180, 0xF1FF),
    progress: Callable[[ScanProgress], None] | None = None,
) -> ScanReport:
    """Discover ECUs, then for each: services, sessions and data identifiers."""
    ids = (
        list(ids) if ids is not None else list(DEFAULT_29BIT_RANGE if scanner.config.extended else DEFAULT_11BIT_RANGE)
    )
    report = ScanReport()
    report.responders = scanner.discover_ecus(ids, progress=progress)
    for r in report.responders:
        if scanner.stopped:
            break
        report.services[r.request_id] = scanner.discover_services(r, progress=progress)
        report.sessions[r.request_id] = scanner.discover_sessions(r)
        if any(s.service == 0x22 for s in report.services[r.request_id]):
            report.dids[r.request_id] = scanner.discover_dids(r, did_range[0], did_range[1], progress=progress)
    return report
