"""High-level operations shared by the CLI, the MCP server and the GUI. Every function returns plain JSON-ready data."""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from . import dbc as dbcmod
from .analysis import correlate as corrmod
from .analysis import diff as diffmod
from .analysis import expert as expmod
from .analysis import fingerprint as fpmod
from .analysis import infer as infermod
from .analysis import transactions as txmod
from .analysis.busload import BusLoadMeter, load_series
from .analysis.stats import BusMap
from .capture import CaptureStore, config_from_settings
from .dissect.tables import decode_dtc, decode_vin, dtc_range_hint, encode_dtc
from .frame import Frame
from .settings import Settings, settings


def open_capture(path: str | Path, s: Settings | None = None) -> tuple[CaptureStore, list[str]]:
    s = s or settings()
    cfg, errors = config_from_settings(s)
    store = CaptureStore.from_file(path, cfg)
    return store, errors


def frames_of(store: CaptureStore, display_filter: str = "") -> list[Frame]:
    if not display_filter:
        return store.snapshot()
    return [store.frame(i) for i in store.select(display_filter)]


def frame_rows(store: CaptureStore, indices: Sequence[int]) -> list[dict[str, Any]]:
    rows = []
    first = store.frames[0].timestamp if store.frames else 0.0
    for i in indices:
        f, proto, info = store.summary(i)
        rows.append(
            {
                "no": i + 1,
                "time": round(f.timestamp - first, 6),
                "channel": f.channel,
                "dir": "tx" if f.tx else "rx",
                "id": f.id_str(),
                "kind": f.kind(),
                "dlc": f.dlc,
                "data": f.data_hex(),
                "protocol": proto,
                "info": info,
                **({"label": f.label} if f.label else {}),
            }
        )
    return rows


def id_statistics(store: CaptureStore, display_filter: str = "", s: Settings | None = None) -> dict[str, Any]:
    s = s or settings()
    frames = frames_of(store, display_filter)
    bm = BusMap().extend(frames)
    meter = BusLoadMeter(s.get("capture.bitrate"), s.get("capture.data_bitrate"))
    for f in frames:
        meter.add(f)
    series = load_series(frames, s.get("capture.bitrate"), s.get("capture.data_bitrate"), 1.0)
    return {
        "frames": len(frames),
        "ids": len(bm.ids),
        "duration_s": round(bm.last - bm.first, 6) if frames else 0,
        "bitrate": s.get("capture.bitrate"),
        "busload_avg_pct": round(sum(v for _, v in series) / len(series), 2) if series else 0.0,
        "busload_peak_pct": round(max((v for _, v in series), default=0.0), 2),
        "table": bm.table(),
    }


def infer_signals(
    store: CaptureStore, can_id: int | None = None, display_filter: str = "", s: Settings | None = None
) -> list[dict]:
    s = s or settings()
    frames = frames_of(store, display_filter)
    if can_id is not None:
        frames = [f for f in frames if f.arbitration_id == can_id]
    results = infermod.infer_all(
        frames,
        counter_min_ratio=s.get("analysis.counter_min_ratio"),
        checksum_min_ratio=s.get("analysis.checksum_min_ratio"),
    )
    return [r.to_dict() for r in results]


def inferred_dbc(store: CaptureStore, path: str | Path, can_id: int | None = None, s: Settings | None = None) -> int:
    s = s or settings()
    frames = store.snapshot() if can_id is None else [f for f in store.snapshot() if f.arbitration_id == can_id]
    db = infermod.to_database(
        infermod.infer_all(
            frames,
            counter_min_ratio=s.get("analysis.counter_min_ratio"),
            checksum_min_ratio=s.get("analysis.checksum_min_ratio"),
        )
    )
    dbcmod.save(db, path)
    return sum(len(m.signals) for m in db.messages.values())


def diff_captures(baseline: CaptureStore, action: CaptureStore, top: int = 25) -> list[dict]:
    return [e.to_dict() for e in diffmod.diff(baseline.snapshot(), action.snapshot())[:top]]


def reference_series(
    store: CaptureStore, obd_pid: int | None = None, signal: str | None = None, csv_path: str | None = None
) -> list[tuple[float, float]]:
    if obd_pid is not None:
        out = []
        for i in store.select(f"obd.pid == {obd_pid} && obd.reply"):
            vals = store.dissect(i).fields().get("obd.value")
            if vals:
                out.append((store.frame(i).timestamp, float(vals[0])))
        return out
    if signal:
        out = []
        for i in store.select(f"dbc.{signal}"):
            vals = store.dissect(i).fields().get(f"dbc.{signal}")
            if vals:
                out.append((store.frame(i).timestamp, float(vals[0])))
        return out
    if csv_path:
        out = []
        for line in Path(csv_path).read_text(encoding="utf-8").splitlines():
            parts = line.replace(";", ",").split(",")
            try:
                out.append((float(parts[0]), float(parts[1])))
            except (ValueError, IndexError):
                continue
        return out
    raise ValueError("give an OBD PID, a DBC signal name or a CSV of time,value")


def correlate(
    store: CaptureStore,
    obd_pid: int | None = None,
    signal: str | None = None,
    csv_path: str | None = None,
    top: int = 10,
) -> dict[str, Any]:
    ref = reference_series(store, obd_pid, signal, csv_path)
    cands = corrmod.correlate(store.snapshot(), ref, top=top)
    rows = []
    for c in cands:
        d = c.to_dict()
        d["suggested_factor"] = corrmod.nice_factor(c.factor)
        rows.append(d)
    return {"reference_samples": len(ref), "candidates": rows}


def fingerprint(store: CaptureStore, db_path: str | None = None, s: Settings | None = None) -> dict[str, Any]:
    s = s or settings()
    fp = fpmod.fingerprint(store.snapshot())
    out: dict[str, Any] = {"fingerprint": fp.to_dict(), "c0f": fp.to_c0f()}
    if db_path:
        db = fpmod.FingerprintDB(db_path)
        out["matches"] = [
            {"score": sc, "make": e.make, "model": e.model, "year": e.year, "trim": e.trim}
            for sc, e in db.match(fp, s.get("analysis.fingerprint_tolerance"))[:5]
        ]
    return out


def expert_config(s: Settings) -> expmod.ExpertConfig:
    return expmod.ExpertConfig(
        s.get("analysis.expert_learn_seconds"),
        s.get("analysis.injection_ratio"),
        s.get("analysis.busload_warn"),
        s.get("capture.bitrate"),
    )


def expert_info(store: CaptureStore, s: Settings | None = None, min_severity: str = "chat") -> dict[str, Any]:
    s = s or settings()
    ex = expmod.analyse_store(store, expert_config(s))
    floor = expmod.SEVERITIES.index(min_severity)
    out: dict[str, Any] = {
        "summary": ex.summary(),
        "findings": [f.to_dict() for f in ex.findings if expmod.SEVERITIES.index(f.severity) >= floor],
    }
    score = expmod.score_ids(store, ex)
    if score is not None:
        out["ids_evaluation"] = score.to_dict()
    return out


def diagnostic_transactions(store: CaptureStore) -> list[dict]:
    return [t.to_dict() for t in txmod.transactions(store)]


def decode_vin_text(vin: str) -> dict[str, str]:
    return decode_vin(vin)


def decode_dtc_text(code: str) -> dict[str, str]:
    code = code.strip().upper()
    if len(code) == 4 and all(c in "0123456789ABCDEF" for c in code):
        b = bytes.fromhex(code)
        code = decode_dtc(b[0], b[1])
    raw = encode_dtc(code)
    return {"dtc": code, "raw": raw.hex().upper(), "meaning": dtc_range_hint(code)}


def scan_diagnostics(
    source_uri: str,
    ids: str | None = None,
    did_range: tuple[int, int] = (0xF180, 0xF1FF),
    extended: bool = False,
    include_write_services: bool = False,
    rate: float = 80.0,
    confirm_physical: bool = False,
    progress=None,
) -> dict:
    """Open a source, discover ECUs and their services, sessions and data identifiers, then close. Returns JSON-ready data.

    This transmits. It refuses a physical bus unless confirm_physical is True, and never probes state-changing services
    unless include_write_services is True.
    """
    from . import scan as scanmod
    from .sources import SourceError, open_source

    try:
        src = open_source(source_uri)
        src.open()
    except (SourceError, ValueError) as exc:
        raise ValueError(str(exc)) from exc
    try:
        cfg = scanmod.ScanConfig(rate=rate, extended=extended, include_write_services=include_write_services)
        try:
            scanner = scanmod.DiagnosticScanner(src, cfg, confirm_physical=confirm_physical)
        except scanmod.ScanError as exc:
            raise ValueError(str(exc)) from exc
        scanner.arm()
        id_iter = None
        if ids:
            id_iter = [i for term in ids.replace(",", " ").split() for i in scanmod.id_range(term)]
        report = scanmod.full_scan(scanner, id_iter, did_range, progress)
        return report.to_dict()
    finally:
        src.close()
