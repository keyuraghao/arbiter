"""Diagnostic transactions: pair each UDS / OBD-II request with its response, like Wireshark's request/response tracking."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from ..frame import Frame

if TYPE_CHECKING:
    from ..capture import CaptureStore


@dataclass
class Transaction:
    request: int
    response: int | None
    request_id: int
    response_id: int | None
    protocol: str
    service: str
    request_info: str
    response_info: str
    latency_ms: float | None
    outcome: str  # positive, negative:<name>, pending, no response

    def to_dict(self) -> dict:
        return {
            "request_frame": self.request + 1,
            "response_frame": self.response + 1 if self.response is not None else None,
            "request_id": f"0x{self.request_id:X}",
            "response_id": f"0x{self.response_id:X}" if self.response_id is not None else None,
            "protocol": self.protocol,
            "service": self.service,
            "request": self.request_info,
            "response": self.response_info,
            "latency_ms": round(self.latency_ms, 3) if self.latency_ms is not None else None,
            "outcome": self.outcome,
        }


def _responders(req_id: int, extended: bool, learned: dict[int, int]) -> set[int] | None:
    """Ids a response may come from; None means any id (unknown pairing)."""
    if req_id in learned:
        return {learned[req_id]}
    if not extended:
        if req_id == 0x7DF:
            return set(range(0x7E8, 0x7F0))
        if 0x7E0 <= req_id <= 0x7E7:
            return {req_id + 8}
        return None
    ta, sa = (req_id >> 8) & 0xFF, req_id & 0xFF
    if (req_id >> 16) & 0xFF == 0xDB:
        return {(req_id & 0xFF000000) | 0xDA0000 | (sa << 8) | t for t in range(256)}
    return {(req_id & 0xFFFF0000) | (sa << 8) | ta}


def transactions(store: CaptureStore, timeout: float = 2.0) -> list[Transaction]:
    open_reqs: list[tuple[int, Frame, dict, str, str]] = []
    out: list[Transaction] = []
    with store.lock:
        base = store.base
        rows = [(base + k, p) for k, p in enumerate(store.protocols) if p in ("UDS", "OBD-II")]
    learned = store.engine.isotp.learned
    for idx, proto in rows:
        d = store.dissect(idx)
        f = store.frame(idx)
        fields = d.fields()
        is_reply = bool(
            fields.get("uds.reply") or fields.get("uds.negative") or fields.get("obd.reply") or fields.get("obd.nrc")
        )
        # expire stale requests
        still = []
        for r in open_reqs:
            if f.timestamp - r[1].timestamp > timeout:
                rf = r[1]
                out.append(
                    Transaction(
                        r[0], None, rf.arbitration_id, None, r[3], r[4], store.summary(r[0])[2], "", None, "no response"
                    )
                )
            else:
                still.append(r)
        open_reqs = still
        if not is_reply:
            service = (
                fields.get("uds.service")
                or fields.get("obd.pid.name")
                or [d.info.split("request")[-1].strip() or proto]
            )[0]
            if proto == "OBD-II":
                mode = (fields.get("obd.mode") or [0])[0]
                service = f"mode 0x{mode:02X}"
            open_reqs.append((idx, f, fields, proto, str(service)))
            continue
        # match the oldest open request this response can answer
        for k, (ridx, rf, _rfields, rproto, service) in enumerate(open_reqs):
            allowed = _responders(rf.arbitration_id, rf.extended, learned)
            if allowed is not None and f.arbitration_id not in allowed:
                continue
            if rproto != proto and not fields.get("uds.negative"):
                continue
            pending = (fields.get("uds.nrc") or [0])[0] == 0x78
            if fields.get("uds.negative") or fields.get("obd.nrc"):
                outcome = "pending" if pending else "negative:" + str((fields.get("uds.nrc.name") or ["rejected"])[0])
            else:
                outcome = "positive"
            latency = (f.timestamp - rf.timestamp) * 1000
            out.append(
                Transaction(
                    ridx,
                    idx,
                    rf.arbitration_id,
                    f.arbitration_id,
                    proto,
                    service,
                    store.summary(ridx)[2],
                    d.info,
                    latency,
                    outcome,
                )
            )
            if not pending:
                del open_reqs[k]
            break
    for r in open_reqs:
        out.append(
            Transaction(
                r[0], None, r[1].arbitration_id, None, r[3], r[4], store.summary(r[0])[2], "", None, "no response"
            )
        )
    out.sort(key=lambda t: t.request)
    return out
