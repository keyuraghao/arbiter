"""The capture store: frames plus their list summaries, dissection cache and filtered view.

Frames are addressed by absolute index (frame number minus one), which stays stable when the ring buffer drops old frames.
"""

from __future__ import annotations

import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import dbc as dbcmod
from . import formats
from .dissect import custom
from .dissect.engine import DissectConfig, Engine, plain_info
from .dissect.fields import Dissection
from .filter import CompiledFilter, compile_filter, frame_resolver
from .frame import Frame
from .settings import Settings, parse_decode_as


@dataclass
class IdMask:
    include: bool
    can_id: int
    mask: int


class CaptureFilter:
    """cansniffer-style id/mask terms: `+7E0/7F0 -100`. With any `+` term a frame must match one; `-` terms then drop matches."""

    def __init__(self, text: str = "") -> None:
        self.text = text.strip()
        self.terms: list[IdMask] = []
        for raw in self.text.replace(",", " ").split():
            include = not raw.startswith("-")
            body = raw.lstrip("+-")
            if not body:
                raise ValueError(f"empty capture filter term {raw!r}")
            ident, _, mask = body.partition("/")
            try:
                can_id = int(ident, 16)
                m = int(mask, 16) if mask else (0x1FFFFFFF if can_id > 0x7FF or len(ident) > 3 else 0x7FF)
            except ValueError as exc:
                raise ValueError(f"capture filter term {raw!r} must be hex id[/mask]") from exc
            self.terms.append(IdMask(include, can_id, m))
        self.has_include = any(t.include for t in self.terms)

    def __call__(self, frame: Frame) -> bool:
        if not self.terms:
            return True
        cid = frame.arbitration_id
        if self.has_include and not any(t.include and (cid & t.mask) == (t.can_id & t.mask) for t in self.terms):
            return False
        return not any(not t.include and (cid & t.mask) == (t.can_id & t.mask) for t in self.terms)


def config_from_settings(s: Settings) -> tuple[DissectConfig, list[str]]:
    """Build the dissector configuration, collecting load errors instead of failing so one bad file cannot block a capture."""
    errors: list[str] = []
    db: dbcmod.Database | None = None
    for path in s.get("dissect.dbc_files"):
        try:
            loaded = dbcmod.load(path)
            if db is None:
                db = loaded
            else:
                db.merge(loaded)
        except (OSError, ValueError) as exc:
            errors.append(f"DBC {path}: {exc}")
    protos = []
    for path in s.get("dissect.protocol_files"):
        try:
            protos.append(custom.load(path))
        except (OSError, custom.ProtocolError) as exc:
            errors.append(f"protocol {path}: {exc}")
    cfg = DissectConfig(
        isotp_ids=set(s.get("dissect.isotp_ids")),
        extended_addressing=set(s.get("dissect.extended_addressing")),
        learn_isotp=s.get("dissect.learn_isotp"),
        j1939=s.get("dissect.j1939"),
        canopen=s.get("dissect.canopen"),
        dbc=db,
        protocols=protos,
        decode_as=parse_decode_as(s.get("dissect.decode_as")),
    )
    return cfg, errors


class CaptureStore:
    CACHE = 4096

    def __init__(self, config: DissectConfig | None = None, max_frames: int = 2_000_000, name: str = "") -> None:
        self.name = name
        self.max_frames = max_frames
        self.engine = Engine(config)
        self.frames: list[Frame] = []
        self.protocols: list[str] = []
        self.infos: list[str | None] = []  # None: plain frame, Info derived on demand
        self.base = 0  # absolute index of frames[0]
        self.lock = threading.RLock()
        self._cache: OrderedDict[int, Dissection] = OrderedDict()
        self._filter: CompiledFilter = compile_filter("")
        self.view: list[int] | None = None  # absolute indices passing the display filter, None when unfiltered
        self._listeners: list[Callable[[int, int], None]] = []
        self.generation = 0  # bumps when indices are rewritten (trim or re-dissect) so views can refresh
        self._last_ts: float | None = None
        self.monotonic = True
        self.capture_filter = CaptureFilter()
        self.dropped_by_capture_filter = 0

    # ---- ingest -------------------------------------------------------
    def __len__(self) -> int:
        return self.base + len(self.frames)

    @property
    def count(self) -> int:
        return len(self.frames)

    def first_index(self) -> int:
        return self.base

    def append(self, frame: Frame) -> int:
        return self.extend([frame])

    def extend(self, frames: Iterable[Frame]) -> int:
        """Append frames in order. Returns how many were stored (capture-filtered frames are counted separately)."""
        added = 0
        start = None
        with self.lock:
            for f in frames:
                if not self.capture_filter(f):
                    self.dropped_by_capture_filter += 1
                    continue
                if self.monotonic and self._last_ts is not None and f.timestamp < self._last_ts:
                    f.timestamp = self._last_ts
                self._last_ts = f.timestamp
                idx = self.base + len(self.frames)
                if start is None:
                    start = idx
                self.frames.append(f)
                try:
                    proto, info = self.engine.feed(idx, f)
                except Exception as exc:  # a dissector bug must never lose the frame
                    proto, info = (
                        "CAN",
                        f"{f.id_str()} [{f.dlc}] {f.data_hex()}  (dissector error: {type(exc).__name__})",
                    )
                self.protocols.append(proto)
                self.infos.append(info)
                if self.view is not None and self._matches(idx):
                    self.view.append(idx)
                added += 1
            if len(self.frames) > self.max_frames:
                self._trim(len(self.frames) - self.max_frames + self.max_frames // 10)
            listeners = list(self._listeners)
        if added and start is not None:
            for cb in listeners:
                cb(start, added)
        return added

    def _trim(self, n: int) -> None:
        n = min(n, len(self.frames))
        del self.frames[:n], self.protocols[:n], self.infos[:n]
        self.base += n
        for k in [k for k in self.engine.events if k < self.base]:
            del self.engine.events[k]
        self.engine.periods.trim(self.base)
        for k in [k for k in self._cache if k < self.base]:
            del self._cache[k]
        if self.view is not None:
            self.view = [i for i in self.view if i >= self.base]
        self.generation += 1

    def subscribe(self, callback: Callable[[int, int], None]) -> Callable[[], None]:
        with self.lock:
            self._listeners.append(callback)
        return lambda: self._listeners.remove(callback) if callback in self._listeners else None

    def clear(self) -> None:
        with self.lock:
            self.frames, self.protocols, self.infos = [], [], []
            self.base = 0
            self._cache.clear()
            self.engine.reset()
            self.view = [] if self._filter.text else None
            self._last_ts = None
            self.dropped_by_capture_filter = 0
            self.generation += 1

    # ---- access -------------------------------------------------------
    def frame(self, index: int) -> Frame:
        with self.lock:
            return self.frames[index - self.base]

    def summary(self, index: int) -> tuple[Frame, str, str]:
        with self.lock:
            i = index - self.base
            f = self.frames[i]
            info = self.infos[i]
            return f, self.protocols[i], info if info is not None else plain_info(f)

    def dissect(self, index: int) -> Dissection:
        with self.lock:
            hit = self._cache.get(index)
            if hit is not None:
                self._cache.move_to_end(index)
                return hit
            d = self.engine.dissect(index, self.frames[index - self.base])
            self._cache[index] = d
            if len(self._cache) > self.CACHE:
                self._cache.popitem(last=False)
            return d

    def snapshot(self) -> list[Frame]:
        with self.lock:
            return list(self.frames)

    def indices(self) -> list[int]:
        with self.lock:
            return list(self.view) if self.view is not None else list(range(self.base, self.base + len(self.frames)))

    # ---- filtering ----------------------------------------------------
    @property
    def display_filter(self) -> str:
        return self._filter.text

    def _resolver(self, index: int, flt: CompiledFilter):
        k = index - self.base
        frame = self.frames[k]
        if not flt.dissect_for(self.protocols[k]):
            return frame_resolver(frame, index + 1)
        fields = self.dissect(index).fields()
        return lambda name: fields.get(name, [])

    def _matches(self, index: int, flt: CompiledFilter | None = None) -> bool:
        flt = flt or self._filter
        return flt(self._resolver(index, flt))

    def set_filter(
        self, text: str, progress: Callable[[float], None] | None = None, cancel: threading.Event | None = None
    ) -> int:
        """Apply a display filter to everything captured so far and keep applying it to new frames. Returns the match count."""
        flt = compile_filter(text)
        if not flt.text:
            with self.lock:
                self._filter, self.view = flt, None
                self.generation += 1
                return len(self.frames)
        matched: list[int] = []
        with self.lock:
            total = len(self.frames)
            start = self.base
        step = max(1, total // 100)
        for k in range(total):
            if cancel is not None and cancel.is_set():
                return -1
            with self.lock:
                idx = start + k
                if not self.base <= idx < self.base + len(self.frames):
                    continue  # trimmed (or cleared) while we were scanning
                if self._matches(idx, flt):
                    matched.append(idx)
            if progress and k % step == 0:
                progress(k / max(1, total))
        with self.lock:
            # frames that arrived while we were scanning
            end = self.base + len(self.frames)
            for idx in range(max(start + total, self.base), end):
                if self._matches(idx, flt):
                    matched.append(idx)
            self._filter, self.view = flt, [i for i in matched if i >= self.base]
            self.generation += 1
        return len(matched)

    def select(self, text: str) -> list[int]:
        """Indices matching a filter without changing the store's own display filter."""
        flt = compile_filter(text)
        with self.lock:
            return [i for i in range(self.base, self.base + len(self.frames)) if self._matches(i, flt)]

    # ---- configuration ------------------------------------------------
    def reconfigure(self, config: DissectConfig) -> None:
        """Swap dissector configuration (DBC, Decode As, ISO-TP ids) and re-dissect everything captured so far."""
        with self.lock:
            self.engine = Engine(config)
            self._cache.clear()
            for k, f in enumerate(self.frames):
                idx = self.base + k
                try:
                    self.protocols[k], self.infos[k] = self.engine.feed(idx, f)
                except Exception as exc:
                    self.protocols[k], self.infos[k] = "CAN", f"dissector error: {type(exc).__name__}"
            if self._filter.text:
                self.view = [i for i in range(self.base, self.base + len(self.frames)) if self._matches(i)]
            self.generation += 1

    # ---- files --------------------------------------------------------
    @classmethod
    def from_file(
        cls, path: str | Path, config: DissectConfig | None = None, max_frames: int = 50_000_000
    ) -> CaptureStore:
        store = cls(config, max_frames=max_frames, name=Path(path).name)
        batch: list[Frame] = []
        for f in formats.load(path):
            batch.append(f)
            if len(batch) >= 5000:
                store.extend(batch)
                batch = []
        store.extend(batch)
        return store

    def save(self, path: str | Path, indices: Iterable[int] | None = None) -> int:
        with self.lock:
            frames = (
                self.snapshot() if indices is None else [self.frames[i - self.base] for i in indices if i >= self.base]
            )
        return formats.save(path, frames)

    def info(self) -> dict[str, Any]:
        with self.lock:
            n = len(self.frames)
            first = self.frames[0].timestamp if n else 0.0
            last = self.frames[-1].timestamp if n else 0.0
            protos: dict[str, int] = {}
            for p in self.protocols:
                protos[p] = protos.get(p, 0) + 1
            return {
                "name": self.name,
                "frames": n,
                "first_frame_number": self.base + 1 if n else 0,
                "dropped_old_frames": self.base,
                "duration_s": round(last - first, 6),
                "ids": len({(f.arbitration_id, f.extended) for f in self.frames}),
                "protocols": protos,
                "display_filter": self._filter.text,
                "displayed": len(self.view) if self.view is not None else n,
            }
