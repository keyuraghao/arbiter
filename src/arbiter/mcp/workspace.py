"""Agent workspace: open captures, live sessions, replays and bisect sessions, with path sandboxing.

Every public method returns JSON-ready data and raises WorkspaceError for failures the agent should read and correct.
"""

from __future__ import annotations

import itertools
import json
import os
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import __version__
from ..core import dbc as dbcmod
from ..core import formats, service
from ..core.analysis import bisect as bisectmod
from ..core.analysis import diff as diffmod
from ..core.analysis.busload import BusLoadMeter
from ..core.analysis.stats import BusMap
from ..core.capture import CaptureFilter, CaptureStore, config_from_settings
from ..core.dissect import FIELDS, custom
from ..core.dissect.engine import Engine
from ..core.filter import FilterError, compile_filter
from ..core.frame import Frame, parse_compact
from ..core.replay import Replayer, ReplayError
from ..core.session import CaptureSession
from ..core.settings import BY_KEY, SCHEMA, Settings, settings
from ..core.sources import SourceError, list_sources, open_source
from ..core.sources.simulator import VehicleSimulator

MAX_ROWS = 500


class WorkspaceError(Exception):
    pass


@dataclass
class Entry:
    id: str
    store: CaptureStore
    origin: str
    session: CaptureSession | None = None
    simulator: VehicleSimulator | None = None
    created: float = field(default_factory=time.time)
    meter: BusLoadMeter | None = None


def _allowed_from_env() -> list[str]:
    raw = os.environ.get("ARBITER_ALLOWED_PATHS", "")
    return [p for p in raw.split(";" if sys.platform == "win32" else ":") if p]


class Workspace:
    def __init__(
        self,
        allow: list[str] | None = None,
        allow_replay: bool = False,
        allow_physical: bool = False,
        allow_scan: bool = False,
        s: Settings | None = None,
    ) -> None:
        roots = list(allow or []) + _allowed_from_env()
        if not roots:
            roots = [os.getcwd()]
        self.roots = [Path(r).expanduser().resolve() for r in roots]
        self.allow_replay = allow_replay
        self.allow_physical = allow_physical and (allow_replay or allow_scan)
        self.allow_scan = allow_scan
        self.settings = s or settings()
        self.entries: dict[str, Entry] = {}
        self.replays: dict[str, tuple[Replayer, Any]] = {}
        self.bisects: dict[str, dict[str, Any]] = {}
        self._ids = itertools.count(1)
        self._lock = threading.RLock()
        self.activity: list[dict[str, Any]] = []
        self.gui: Any = None  # BridgeClient, created lazily
        self._memo: dict[tuple, Any] = {}
        self.settings.subscribe(self._on_setting)

    # ---- helpers ----------------------------------------------------------
    def _on_setting(self, key: str, _value: Any) -> None:
        if key.startswith("dissect."):
            cfg, _ = config_from_settings(self.settings)
            for e in list(self.entries.values()):
                e.store.reconfigure(cfg)

    def path(self, raw: str, must_exist: bool = True) -> Path:
        """Resolve a path and refuse anything outside the allowed directories (symlinks and .. resolved first)."""
        if not raw or "\x00" in raw:
            raise WorkspaceError("empty or invalid path")
        p = Path(raw).expanduser()
        if not p.is_absolute():
            p = self.roots[0] / p
        try:
            p = p.resolve()
        except (OSError, RuntimeError) as exc:
            raise WorkspaceError(f"cannot resolve {raw}: {exc}") from exc
        if not any(p == r or r in p.parents for r in self.roots):
            raise WorkspaceError(
                f"{p} is outside the allowed directories ({', '.join(map(str, self.roots))}); start the server with --allow DIR"
            )
        if must_exist and not p.exists():
            raise WorkspaceError(f"{p} does not exist")
        return p

    def entry(self, capture_id: str) -> Entry:
        e = self.entries.get(capture_id)
        if e is None:
            if capture_id == "gui":
                return self.gui_snapshot_entry()
            known = ", ".join(self.entries) or "none open"
            raise WorkspaceError(f"no capture {capture_id!r} (open captures: {known})")
        return e

    def _new_id(self, prefix: str) -> str:
        return f"{prefix}{next(self._ids)}"

    def _add(self, prefix: str, store: CaptureStore, origin: str, **kw: Any) -> Entry:
        with self._lock:
            e = Entry(self._new_id(prefix), store, origin, **kw)
            self.entries[e.id] = e
            return e

    def _store(self) -> CaptureStore:
        cfg, _ = config_from_settings(self.settings)
        return CaptureStore(cfg, self.settings.get("capture.max_frames"))

    @staticmethod
    def _check_filter(text: str) -> None:
        try:
            compile_filter(text)
        except FilterError as exc:
            raise WorkspaceError(f"display filter error: {exc}") from exc

    def _frame_number(self, e: Entry, number: int) -> int:
        idx = number - 1
        if idx < e.store.base or idx >= len(e.store):
            raise WorkspaceError(f"frame {number} is not in capture {e.id} (frames {e.store.base + 1}-{len(e.store)})")
        return idx

    def memo(self, capture_id: str, op: str, args: tuple, fn):
        """Cache an expensive analysis until the capture or the settings change, so agents can re-ask cheaply."""
        e = self.entry(capture_id)
        key = (
            capture_id,
            op,
            args,
            len(e.store),
            e.store.generation,
            json.dumps(self.settings.as_dict(), sort_keys=True),
        )
        with self._lock:
            if key in self._memo:
                return self._memo[key]
        value = fn()
        with self._lock:
            self._memo[key] = value
            while len(self._memo) > 128:
                self._memo.pop(next(iter(self._memo)))
        return value

    def log(self, tool: str, args: dict[str, Any]) -> None:
        item = {
            "time": time.time(),
            "tool": tool,
            "args": {k: v for k, v in args.items() if v not in (None, "", [], {})},
        }
        self.activity.append(item)
        del self.activity[:-200]
        if self.gui is not None and self.settings.get("mcp.show_agent_activity"):
            try:
                self.gui.call("agent_activity", **item)
            except Exception:
                pass

    # ---- overview -----------------------------------------------------------
    def overview(self) -> dict[str, Any]:
        return {
            "version": __version__,
            "allowed_directories": [str(r) for r in self.roots],
            "replay_tools": "enabled" if self.allow_replay else "disabled (start with --allow-replay)",
            "scan_tool": "enabled" if self.allow_scan else "disabled (start with --allow-scan)",
            "physical_replay": self.allow_physical,
            "captures": [self.summary(cid) for cid in self.entries],
            "replays": {rid: r.status.__dict__ for rid, (r, _) in self.replays.items()},
            "gui_attached": self.gui_status().get("attached", False),
            "settings": self.settings.as_dict(),
        }

    def sources(self) -> list[dict]:
        return list_sources()

    # ---- captures -------------------------------------------------------------
    def open_capture(self, path: str) -> dict[str, Any]:
        p = self.path(path)
        cfg, errors = config_from_settings(self.settings)
        try:
            store = CaptureStore.from_file(p, cfg)
        except (OSError, ValueError) as exc:
            raise WorkspaceError(f"cannot read {p}: {exc}") from exc
        e = self._add("cap", store, str(p))
        out = self.summary(e.id)
        if errors:
            out["warnings"] = errors
        return out

    def simulate(self, seconds: float = 30.0, seed: int = 1, level: int = 1, attack: str = "none") -> dict[str, Any]:
        if not 0 < seconds <= 600:
            raise WorkspaceError("seconds must be in (0, 600]")
        try:
            sim = VehicleSimulator(seed=seed, level=level, attack=attack)
        except ValueError as exc:
            raise WorkspaceError(str(exc)) from exc
        store = self._store()
        store.extend(sim.generate(seconds))
        store.name = f"simulated seed={seed} level={level} attack={attack}"
        e = self._add("sim", store, store.name, simulator=sim)
        return self.summary(e.id)

    def answer_key(self, capture_id: str) -> dict[str, Any]:
        e = self.entry(capture_id)
        if e.simulator is None:
            raise WorkspaceError("answer keys exist only for simulated captures")
        return e.simulator.answer_key()

    def start_live(self, source: str, capture_filter: str = "", max_seconds: float | None = None) -> dict[str, Any]:
        store = self._store()
        try:
            store.capture_filter = CaptureFilter(capture_filter)
            sess = CaptureSession(source, store, max_seconds=max_seconds)
        except (SourceError, ValueError) as exc:
            raise WorkspaceError(str(exc)) from exc
        meter = BusLoadMeter(self.settings.get("capture.bitrate"), self.settings.get("capture.data_bitrate"))

        def feed_meter(start: int, n: int) -> None:
            for i in range(max(start, store.base), start + n):
                meter.add(store.frame(i))

        store.subscribe(feed_meter)
        try:
            sess.start()
        except SourceError as exc:
            raise WorkspaceError(str(exc)) from exc
        store.name = f"live {sess.source.describe()}"
        sim = sess.source if isinstance(sess.source, VehicleSimulator) else None
        e = self._add("live", store, sess.source.describe(), session=sess, simulator=sim, meter=meter)
        return self.live_status(e.id)

    def live_status(self, capture_id: str) -> dict[str, Any]:
        e = self.entry(capture_id)
        out = self.summary(capture_id)
        if e.session is not None:
            out.update(
                {
                    "running": e.session.running,
                    "frames_per_second": round(e.session.rate(), 1),
                    "error": e.session.error or None,
                    "seconds": round(time.time() - e.session.started, 2),
                }
            )
        if e.meter is not None:
            out["busload_pct"] = round(e.meter.load(), 2)
        return out

    def stop_live(self, capture_id: str) -> dict[str, Any]:
        e = self.entry(capture_id)
        if e.session is None:
            raise WorkspaceError(f"{capture_id} is not a live capture")
        e.session.stop()
        return self.live_status(capture_id)

    def close(self, capture_id: str) -> dict[str, Any]:
        e = self.entry(capture_id)
        if e.session is not None:
            e.session.stop()
        with self._lock:
            self.entries.pop(capture_id, None)
        return {"closed": capture_id}

    def summary(self, capture_id: str) -> dict[str, Any]:
        e = self.entry(capture_id)
        info = e.store.info()
        info.update(
            {
                "capture_id": e.id,
                "origin": e.origin,
                "live": e.session is not None and e.session.running,
                "learned_isotp_pairs": {f"0x{k:X}": f"0x{v:X}" for k, v in e.store.engine.isotp.learned.items()},
            }
        )
        return info

    def list_frames(
        self, capture_id: str, display_filter: str = "", offset: int = 0, limit: int = 50
    ) -> dict[str, Any]:
        self._check_filter(display_filter)
        e = self.entry(capture_id)
        limit = max(1, min(limit, MAX_ROWS))
        idx = e.store.select(display_filter) if display_filter else e.store.indices()
        page = idx[max(0, offset) : max(0, offset) + limit]
        return {"total_matching": len(idx), "offset": offset, "frames": service.frame_rows(e.store, page)}

    def frame_detail(self, capture_id: str, frame_number: int) -> dict[str, Any]:
        e = self.entry(capture_id)
        d = e.store.dissect(self._frame_number(e, frame_number)).to_dict()
        d["frame_number"] = frame_number
        return d

    def count(self, capture_id: str, display_filter: str) -> dict[str, Any]:
        self._check_filter(display_filter)
        e = self.entry(capture_id)
        return {
            "matching": len(e.store.select(display_filter)) if display_filter else e.store.count,
            "total": e.store.count,
        }

    def fields(self, prefix: str = "") -> list[dict[str, str]]:
        from ..core.dissect import canopen, engine, j1939, obd, uds  # noqa: F401  (field registration)

        return [
            {"field": k, "type": FIELDS[k].kind, "description": FIELDS[k].name}
            for k in sorted(FIELDS)
            if k.startswith(prefix)
        ]

    def validate_filter(self, text: str) -> dict[str, Any]:
        try:
            flt = compile_filter(text)
        except FilterError as exc:
            return {"valid": False, "error": str(exc)}
        return {"valid": True, "fields": sorted(flt.fields), "needs_dissection": flt.needs_dissection}

    # ---- analysis -----------------------------------------------------------------
    def id_statistics(
        self, capture_id: str, display_filter: str = "", sort: str = "count", limit: int = 100
    ) -> dict[str, Any]:
        self._check_filter(display_filter)
        res = dict(
            self.memo(
                capture_id,
                "stats",
                (display_filter,),
                lambda: service.id_statistics(self.entry(capture_id).store, display_filter, self.settings),
            )
        )
        key = {
            "count": lambda r: -r["count"],
            "id": lambda r: r["id"],
            "period": lambda r: r["period_ms"] or 1e9,
            "changes": lambda r: -sum(r["byte_changes"]),
        }.get(sort, lambda r: -r["count"])
        res["table"] = sorted(res["table"], key=key)[: max(1, min(limit, MAX_ROWS))]
        return res

    def bus_map(self, capture_id: str, ids: list[str] | None = None, display_filter: str = "") -> list[dict[str, Any]]:
        self._check_filter(display_filter)
        e = self.entry(capture_id)
        wanted = {int(i, 16) for i in ids} if ids else None
        bm = BusMap().extend(
            f for f in service.frames_of(e.store, display_filter) if wanted is None or f.arbitration_id in wanted
        )
        out = []
        for st in bm.sorted():
            row = st.to_dict()
            row["bit_flips"] = {f"{k // 8}.{k % 8}": n for k, n in enumerate(st.bit_flips) if n}
            row["byte_ranges"] = [f"{lo:02X}-{hi:02X}" for lo, hi in zip(st.byte_min, st.byte_max, strict=True)]
            out.append(row)
        return out[:MAX_ROWS]

    def infer(
        self, capture_id: str, can_id: str | None = None, include_constants: bool = False
    ) -> list[dict[str, Any]]:
        cid = int(can_id, 16) if can_id else None
        res = [
            dict(r, fields=list(r["fields"]))
            for r in self.memo(
                capture_id,
                "infer",
                (cid,),
                lambda: service.infer_signals(self.entry(capture_id).store, cid, s=self.settings),
            )
        ]
        if not include_constants:
            for r in res:
                r["fields"] = [f for f in r["fields"] if f["kind"] != "constant"]
            res = [r for r in res if r["fields"]]
        return res[:MAX_ROWS]

    def diff(self, baseline_id: str, action_id: str, top: int = 20) -> list[dict[str, Any]]:
        return service.diff_captures(self.entry(baseline_id).store, self.entry(action_id).store, max(1, min(top, 200)))

    def diff_windows(
        self,
        capture_id: str,
        baseline_start: float,
        baseline_end: float,
        action_start: float,
        action_end: float,
        top: int = 20,
    ) -> list[dict[str, Any]]:
        frames = self.entry(capture_id).store.snapshot()
        if not frames:
            raise WorkspaceError("capture is empty")
        t0 = frames[0].timestamp
        base = [f for f in frames if baseline_start <= f.timestamp - t0 < baseline_end]
        act = [f for f in frames if action_start <= f.timestamp - t0 < action_end]
        if not base or not act:
            raise WorkspaceError("a window holds no frames; times are seconds since the first frame")
        return [x.to_dict() for x in diffmod.diff(base, act)[: max(1, min(top, 200))]]

    def correlate(
        self,
        capture_id: str,
        obd_pid: int | None = None,
        signal: str | None = None,
        series: list[list[float]] | None = None,
        top: int = 10,
    ) -> dict[str, Any]:
        e = self.entry(capture_id)
        if series:
            from ..core.analysis import correlate as corrmod

            t0 = e.store.frames[0].timestamp if e.store.frames else 0.0
            ref = [(t0 + float(t), float(v)) for t, v in series]
            cands = corrmod.correlate(e.store.snapshot(), ref, top=top)
            return {
                "reference_samples": len(ref),
                "candidates": [dict(c.to_dict(), suggested_factor=corrmod.nice_factor(c.factor)) for c in cands],
            }
        try:
            return service.correlate(e.store, obd_pid, signal, None, top)
        except ValueError as exc:
            raise WorkspaceError(str(exc)) from exc

    def fingerprint(self, capture_id: str, match_db: str | None = None) -> dict[str, Any]:
        db = str(self.path(match_db)) if match_db else None
        return service.fingerprint(self.entry(capture_id).store, db, self.settings)

    def expert(self, capture_id: str, min_severity: str = "note", limit: int = 100) -> dict[str, Any]:
        if min_severity not in ("chat", "note", "warn", "error"):
            raise WorkspaceError("min_severity is chat, note, warn or error")
        res = dict(
            self.memo(
                capture_id,
                "expert",
                (min_severity,),
                lambda: service.expert_info(self.entry(capture_id).store, self.settings, min_severity),
            )
        )
        res["findings"] = res["findings"][: max(1, min(limit, MAX_ROWS))]
        return res

    def transactions(self, capture_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self.memo(capture_id, "tx", (), lambda: service.diagnostic_transactions(self.entry(capture_id).store))
        return rows[: max(1, min(limit, MAX_ROWS))]

    def series(
        self, capture_id: str, field_name: str, display_filter: str = "", max_points: int = 2000
    ) -> dict[str, Any]:
        """Time series of any numeric field (dbc.*, obd.value, j1939.spn, custom protocol fields, can.data[n] via raw_series)."""
        if field_name not in FIELDS:
            raise WorkspaceError(f"unknown field {field_name!r}")
        flt = f"({display_filter}) && {field_name}" if display_filter else field_name
        self._check_filter(flt)
        e = self.entry(capture_id)
        idx = e.store.select(flt)
        t0 = e.store.frames[0].timestamp if e.store.frames else 0.0
        step = max(1, len(idx) // max(1, max_points))
        pts = []
        for i in idx[::step]:
            v = e.store.dissect(i).fields().get(field_name, [None])[0]
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                pts.append([round(e.store.frame(i).timestamp - t0, 6), v])
        return {"field": field_name, "points": pts, "matching_frames": len(idx), "decimation": step}

    def raw_series(
        self, capture_id: str, can_id: str, byte: int, bits: int = 8, big_endian: bool = True, max_points: int = 2000
    ) -> dict[str, Any]:
        if bits not in (8, 16, 32) or byte < 0:
            raise WorkspaceError("bits is 8, 16 or 32 and byte >= 0")
        cid = int(can_id, 16)
        e = self.entry(capture_id)
        fr = [f for f in e.store.snapshot() if f.arbitration_id == cid and len(f.data) >= byte + bits // 8]
        t0 = e.store.frames[0].timestamp if e.store.frames else 0.0
        step = max(1, len(fr) // max(1, max_points))
        pts = [
            [
                round(f.timestamp - t0, 6),
                int.from_bytes(f.data[byte : byte + bits // 8], "big" if big_endian else "little"),
            ]
            for f in fr[::step]
        ]
        return {"id": f"0x{cid:X}", "points": pts, "frames": len(fr)}

    def decode(self, frames: list[str]) -> list[dict[str, Any]]:
        """Dissect ad-hoc frames given as cansend strings, in order (so multi-frame ISO-TP reassembles)."""
        if not frames or len(frames) > 1000:
            raise WorkspaceError("give 1 to 1000 frames like '7E8#10144902013147'")
        cfg, _ = config_from_settings(self.settings)
        eng = Engine(cfg)
        out = []
        for k, text in enumerate(frames):
            try:
                f = parse_compact(text, k * 0.001)
            except ValueError as exc:
                raise WorkspaceError(f"frame {k + 1}: {exc}") from exc
            eng.feed(k, f)
            out.append(eng.dissect(k, f).to_dict())
        return out

    # ---- dbc, protocols, export --------------------------------------------------------
    def load_dbc(self, path: str) -> dict[str, Any]:
        p = self.path(path)
        try:
            db = dbcmod.load(p)
        except (OSError, ValueError) as exc:
            raise WorkspaceError(f"cannot parse {p}: {exc}") from exc
        files = self.settings.get("dissect.dbc_files")
        if str(p) not in files:
            self.settings.set("dissect.dbc_files", [*files, str(p)])
        return {
            "messages": len(db.messages),
            "signals": sum(len(m.signals) for m in db.messages.values()),
            "fields": [f"dbc.{s.name}" for m in db.messages.values() for s in m.signals][:200],
        }

    def export_inferred_dbc(self, capture_id: str, path: str, can_id: str | None = None) -> dict[str, Any]:
        p = self.path(path, must_exist=False)
        n = service.inferred_dbc(self.entry(capture_id).store, p, int(can_id, 16) if can_id else None, self.settings)
        return {"path": str(p), "signals": n}

    def define_protocol(self, spec: dict[str, Any], save_path: str | None = None) -> dict[str, Any]:
        try:
            proto = custom.from_dict(spec)
        except custom.ProtocolError as exc:
            raise WorkspaceError(f"protocol definition: {exc}") from exc
        if save_path:
            p = self.path(save_path, must_exist=False)
            custom.save(proto, p)
            files = self.settings.get("dissect.protocol_files")
            if str(p) not in files:
                self.settings.set("dissect.protocol_files", [*files, str(p)])
        else:
            proto.register_fields()
            for e in self.entries.values():
                cfg = e.store.engine.config
                cfg.protocols = [x for x in cfg.protocols if x.name != proto.name] + [proto]
                e.store.reconfigure(cfg)
        return {
            "protocol": proto.name,
            "messages": len(proto.messages),
            "fields": [f"{proto.name}.{f.name}" for m in proto.messages for f in m.fields],
            "saved": bool(save_path),
        }

    def export(self, capture_id: str, path: str, display_filter: str = "") -> dict[str, Any]:
        self._check_filter(display_filter)
        p = self.path(path, must_exist=False)
        e = self.entry(capture_id)
        try:
            n = e.store.save(p, e.store.select(display_filter) if display_filter else None)
        except ValueError as exc:
            raise WorkspaceError(str(exc)) from exc
        return {"path": str(p), "frames": n, "format": p.suffix}

    # ---- settings ----------------------------------------------------------------------
    def get_settings(self) -> list[dict[str, Any]]:
        return [
            {
                "key": o.key,
                "value": self.settings.get(o.key),
                "type": o.kind,
                "label": o.label,
                "help": o.help,
                **({"choices": list(o.choices)} if o.choices else {}),
                **({"min": o.minimum, "max": o.maximum} if o.minimum is not None else {}),
            }
            for o in SCHEMA
        ]

    def set_setting(self, key: str, value: Any) -> dict[str, Any]:
        if key not in BY_KEY:
            raise WorkspaceError(f"unknown setting {key!r}")
        if BY_KEY[key].kind == "pathlist":
            value = [str(self.path(v)) for v in (value if isinstance(value, list) else [value])]
        try:
            return {"key": key, "value": self.settings.set(key, value)}
        except ValueError as exc:
            raise WorkspaceError(str(exc)) from exc

    # ---- simulator ------------------------------------------------------------------------
    def _sim(self, capture_id: str) -> VehicleSimulator:
        e = self.entry(capture_id)
        if e.simulator is None or e.session is None or not e.session.running:
            raise WorkspaceError(
                f"{capture_id} is not a running live simulator capture (start_live_capture with source 'sim:')"
            )
        return e.simulator

    def simulator_state(self, capture_id: str) -> dict[str, Any]:
        st = self._sim(capture_id).state
        return {
            "speed_kmh": round(st.speed, 1),
            "rpm": round(st.rpm),
            "coolant_c": round(st.coolant, 1),
            "doors_locked_bits": st.doors_locked,
            "doors": {
                n: bool(st.doors_locked >> k & 1)
                for k, n in enumerate(("driver", "passenger", "rear_left", "rear_right"))
            },
            "turn_left": st.turn_left,
            "turn_right": st.turn_right,
            "manual_control": st.accelerating is not None,
        }

    def simulator_control(self, capture_id: str, control: str, value: Any) -> dict[str, Any]:
        if control not in ("accelerate", "auto", "doors", "turn_left", "turn_right"):
            raise WorkspaceError("control is accelerate, auto, doors, turn_left or turn_right")
        self._sim(capture_id).control(control, value)
        return self.simulator_state(capture_id)

    # ---- replay ------------------------------------------------------------------------------
    def _target(self, target: str):
        if not self.allow_replay:
            raise WorkspaceError("replay tools are disabled; restart the server with --allow-replay")
        if target in self.entries:
            e = self.entries[target]
            if e.session is None or not e.session.running or not e.session.source.can_send:
                raise WorkspaceError(f"{target} is not a running capture that can transmit")
            return e.session.source, False
        try:
            src = open_source(target)
        except (SourceError, ValueError) as exc:
            raise WorkspaceError(str(exc)) from exc
        if not src.virtual and not self.allow_physical:
            raise WorkspaceError(
                f"{target} looks like a physical bus; agents may only replay onto virtual buses unless the server runs with --allow-physical"
            )
        try:
            src.open()
        except SourceError as exc:
            raise WorkspaceError(str(exc)) from exc
        return src, True

    def _frames_for(
        self, capture_id: str, display_filter: str, start_frame: int | None, end_frame: int | None
    ) -> list[Frame]:
        self._check_filter(display_filter)
        e = self.entry(capture_id)
        idx = e.store.select(display_filter) if display_filter else e.store.indices()
        idx = [
            i
            for i in idx
            if (start_frame is None or i + 1 >= start_frame) and (end_frame is None or i + 1 <= end_frame)
        ]
        if not idx:
            raise WorkspaceError("no frames selected for replay")
        return [e.store.frame(i) for i in idx]

    def replay(
        self,
        capture_id: str,
        target: str,
        display_filter: str = "",
        start_frame: int | None = None,
        end_frame: int | None = None,
        speed: float = 1.0,
        loop: bool = False,
        max_rate: float = 2000.0,
    ) -> dict[str, Any]:
        if not self.allow_replay:
            raise WorkspaceError("replay tools are disabled; restart the server with --allow-replay")
        frames = self._frames_for(capture_id, display_filter, start_frame, end_frame)
        src, owned = self._target(target)
        try:
            rep = Replayer(frames, src, speed, loop, min(max_rate, 8000.0), confirm_physical=self.allow_physical)
        except ReplayError as exc:
            if owned:
                src.close()
            raise WorkspaceError(str(exc)) from exc
        rid = self._new_id("replay")
        self.replays[rid] = (rep, src if owned else None)
        rep.on_done = lambda _st: src.close() if owned else None
        rep.arm().start()
        return {"replay_id": rid, "frames": len(frames), "target": src.describe()}

    def replay_status(self, replay_id: str) -> dict[str, Any]:
        if replay_id not in self.replays:
            raise WorkspaceError(f"no replay {replay_id!r}")
        return dict(self.replays[replay_id][0].status.__dict__)

    def stop_replay(self, replay_id: str) -> dict[str, Any]:
        if replay_id not in self.replays:
            raise WorkspaceError(f"no replay {replay_id!r}")
        self.replays[replay_id][0].stop()
        return self.replay_status(replay_id)

    def bisect_start(self, capture_id: str, target: str, stop_at: int = 8, speed: float = 1.0) -> dict[str, Any]:
        self._target(target)  # permission check early
        frames = self._frames_for(capture_id, "", None, None)
        sid = self._new_id("bisect")
        self.bisects[sid] = {"session": bisectmod.BisectSession(frames, stop_at), "target": target, "speed": speed}
        return {"session_id": sid, **self.bisect_step(sid, None)}

    def bisect_step(self, session_id: str, reproduced: bool | None) -> dict[str, Any]:
        """Report the outcome of the previous replay (None on the first call), then replay the next half synchronously."""
        b = self.bisects.get(session_id)
        if b is None:
            raise WorkspaceError(f"no bisect session {session_id!r}")
        sess: bisectmod.BisectSession = b["session"]
        if reproduced is not None:
            try:
                sess.answer(bool(reproduced))
            except ValueError as exc:
                raise WorkspaceError(str(exc)) from exc
        if sess.done:
            return {
                "session_id": session_id,
                "done": True,
                "range": [sess.lo + 1, sess.hi],
                "candidates": [{"id": f"0x{i}", "frames": n} for i, n in sess.candidates()],
            }
        lo, hi = sess.next_range()
        src, owned = self._target(b["target"])
        try:
            Replayer(sess.frames[lo:hi], src, b["speed"], confirm_physical=self.allow_physical).arm().run()
        except ReplayError as exc:
            raise WorkspaceError(str(exc)) from exc
        finally:
            if owned:
                src.close()
        return {
            "session_id": session_id,
            "done": False,
            "replayed_frames": [lo + 1, hi],
            "steps_left": sess.steps_left(),
            "next": f"check whether the action happened, then call bisect_step(session_id='{session_id}', reproduced=true|false)",
        }

    # ---- diagnostic discovery (active) ---------------------------------------------------
    def scan_diagnostics(
        self,
        source: str,
        ids: str | None = None,
        did_start: int = 0xF180,
        did_end: int = 0xF1FF,
        extended: bool = False,
        include_write_services: bool = False,
        rate: float = 80.0,
    ) -> dict[str, Any]:
        """Discover ECUs and their services, sessions and data identifiers by probing a bus. Requires --allow-scan."""
        from ..core import scan as scanmod
        from ..core.service import scan_diagnostics as run

        if not self.allow_scan:
            raise WorkspaceError("diagnostic discovery is disabled; restart the server with --allow-scan")
        if not 0 <= did_start <= did_end <= 0xFFFF:
            raise WorkspaceError("DID range must be within 0x0000-0xFFFF and start <= end")
        if (did_end - did_start) > 4096:
            raise WorkspaceError("DID range is too wide for one call (max 4096); narrow did_start/did_end")
        # if the source names a running live capture, probe that session's source with the reader paused
        live = self.entries.get(source)
        if live is not None and live.session is not None and live.session.running:
            if not live.session.source.can_send:
                raise WorkspaceError(f"{source} is a capture that cannot transmit")
            src = live.session.source
            if not src.virtual and not self.allow_physical:
                raise WorkspaceError(
                    f"{source} is a physical bus; the server must run with --allow-physical to scan it"
                )
            cfg = scanmod.ScanConfig(rate=rate, extended=extended, include_write_services=include_write_services)
            try:
                scanner = scanmod.DiagnosticScanner(src, cfg, confirm_physical=self.allow_physical).arm()
            except scanmod.ScanError as exc:
                raise WorkspaceError(str(exc)) from exc
            id_iter = [i for term in ids.replace(",", " ").split() for i in scanmod.id_range(term)] if ids else None
            live.session.pause()
            try:
                return scanmod.full_scan(scanner, id_iter, (did_start, did_end)).to_dict()
            finally:
                live.session.resume()
        try:
            return run(source, ids, (did_start, did_end), extended, include_write_services, rate, self.allow_physical)
        except (ValueError, scanmod.ScanError) as exc:
            raise WorkspaceError(str(exc)) from exc

    # ---- GUI bridge ------------------------------------------------------------------------
    def _gui(self):
        from ..bridge import BridgeClient

        if self.gui is None:
            self.gui = BridgeClient()
        return self.gui

    def gui_status(self) -> dict[str, Any]:
        try:
            return {"attached": True, **self._gui().call("status")}
        except (ConnectionError, RuntimeError) as exc:
            self.gui = None
            return {"attached": False, "reason": str(exc)}

    def gui_call(self, cmd: str, **args: Any) -> Any:
        try:
            return self._gui().call(cmd, **args)
        except (ConnectionError, RuntimeError) as exc:
            raise WorkspaceError(str(exc)) from exc

    def gui_snapshot_entry(self) -> Entry:
        """Pull the window's current capture into the workspace as capture id 'gui'."""
        data = self.gui_call("snapshot", max_frames=500000)
        from ..core.formats.candump import parse_lines

        store = self._store()
        store.extend(parse_lines(data.get("lines", [])))
        store.name = f"GUI: {data.get('name', '')}"
        e = Entry("gui", store, "gui window")
        self.entries["gui"] = e
        return e

    def shutdown(self) -> None:
        for e in self.entries.values():
            if e.session is not None:
                e.session.stop()
        for rep, _ in self.replays.values():
            rep.stop()


__all__ = ["Workspace", "WorkspaceError", "formats"]
