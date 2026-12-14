"""Typed, observable settings shared by every surface.

One schema drives the GUI settings window, `arbiter config` and the MCP settings tools. Values persist as JSON in the platform config directory; `subscribe` lets running components react to a change immediately.
"""

from __future__ import annotations

import json
import math
import os
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class Option:
    key: str
    kind: str  # bool, int, float, str, choice, idlist, pathlist
    default: Any
    label: str
    help: str = ""
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple[str, ...] = ()
    live: bool = True  # applies without restarting a capture

    @property
    def group(self) -> str:
        return self.key.split(".", 1)[0]


SCHEMA: tuple[Option, ...] = (
    # Capture
    Option(
        "capture.bitrate",
        "int",
        500000,
        "Nominal bit rate",
        "Used for bus load. 500000 is typical high-speed CAN, 125000 or 250000 for body buses, 33333 for GMLAN single wire.",
        10000,
        1000000,
    ),
    Option(
        "capture.data_bitrate",
        "int",
        2000000,
        "CAN FD data bit rate",
        "Data-phase bit rate for frames with BRS set.",
        500000,
        8000000,
    ),
    Option(
        "capture.max_frames",
        "int",
        2000000,
        "Frames kept in memory",
        "Oldest frames are dropped beyond this; the counter of dropped frames is shown in the status bar.",
        10000,
        50000000,
    ),
    Option(
        "capture.capture_filter",
        "str",
        "",
        "Capture filter",
        "cansniffer style id/mask terms applied before storage, e.g. '+7E0~7F0 -100'. Empty keeps everything.",
        live=False,
    ),
    Option(
        "capture.monotonic_timestamps",
        "bool",
        True,
        "Repair timestamps that go backwards",
        "Some USB adapters reorder timestamps; this keeps relative time monotonic.",
    ),
    # Dissection
    Option(
        "dissect.learn_isotp",
        "bool",
        True,
        "Learn ISO-TP pairs",
        "Treat an id as ISO-TP once a First Frame on it is answered by a Flow Control on another id.",
    ),
    Option(
        "dissect.isotp_ids",
        "idlist",
        [],
        "Extra ISO-TP ids",
        "Ids decoded as ISO-TP in addition to 0x7DF, 0x7E0-0x7EF and 0x18DA/0x18DB.",
    ),
    Option(
        "dissect.extended_addressing",
        "idlist",
        [],
        "ISO-TP extended addressing ids",
        "Ids whose first payload byte is a target address (BMW style).",
    ),
    Option("dissect.j1939", "bool", True, "Decode 29-bit ids as J1939", ""),
    Option(
        "dissect.canopen",
        "bool",
        False,
        "Decode 11-bit ids as CANopen",
        "Industrial buses; leave off for passenger cars.",
    ),
    Option(
        "dissect.decode_as",
        "str",
        "",
        "Decode As",
        "Per-id overrides like Wireshark's Decode As: '7E0=isotp, 123=canopen, 18FEF100=j1939, 456=raw'.",
    ),
    Option("dissect.dbc_files", "pathlist", [], "DBC files", "Signal databases decoded on every matching frame."),
    Option(
        "dissect.protocol_files",
        "pathlist",
        [],
        "Custom protocol files",
        "User-defined protocol definitions (.json) for buses Arbiter has no built-in dissector for.",
    ),
    # Analysis
    Option(
        "analysis.expert_learn_seconds",
        "float",
        5.0,
        "Expert learning window (s)",
        "Timing baseline learned before anomaly rules fire.",
        0.5,
        600,
    ),
    Option(
        "analysis.injection_ratio",
        "float",
        0.5,
        "Injection threshold",
        "Flag a frame arriving faster than this fraction of its learned period.",
        0.05,
        0.95,
    ),
    Option("analysis.busload_warn", "float", 70.0, "Bus load warning (%)", "", 10, 100),
    Option(
        "analysis.counter_min_ratio",
        "float",
        0.9,
        "Counter detection confidence",
        "Share of transitions that must step by +1.",
        0.5,
        1.0,
    ),
    Option(
        "analysis.checksum_min_ratio",
        "float",
        0.97,
        "Checksum detection confidence",
        "Share of frames that must match a checksum model.",
        0.5,
        1.0,
    ),
    Option(
        "analysis.fingerprint_tolerance",
        "float",
        0.15,
        "Fingerprint interval tolerance",
        "Relative timing difference accepted when matching fingerprints.",
        0.01,
        1.0,
    ),
    # Display
    Option("display.theme", "choice", "graphite", "Theme", "", choices=("graphite", "paper")),
    Option("display.font_size", "int", 10, "Font size (pt)", "", 7, 20),
    Option(
        "display.time_format",
        "choice",
        "relative",
        "Time column",
        "",
        choices=("relative", "absolute", "delta", "delta_same_id"),
    ),
    Option("display.colorize", "bool", True, "Colour rows by protocol", ""),
    Option("display.autoscroll", "bool", True, "Follow live capture", ""),
    Option(
        "display.confirm_discard",
        "bool",
        True,
        "Ask before discarding an unsaved live capture",
        "When closing, opening a file or starting a new capture.",
    ),
    Option(
        "display.refresh_ms",
        "int",
        100,
        "UI refresh interval (ms)",
        "How often live views redraw. Lower is smoother, higher is lighter.",
        16,
        2000,
    ),
    Option(
        "display.change_fade_ms",
        "int",
        1500,
        "Changed-byte highlight (ms)",
        "How long a changed byte stays lit in the bus map.",
        100,
        10000,
    ),
    # Agents
    Option(
        "mcp.gui_bridge", "bool", True, "Let MCP agents attach to this window", "Local socket only, current user only."
    ),
    Option(
        "mcp.show_agent_activity", "bool", True, "Show agent activity", "Log each agent tool call in the Agent panel."
    ),
)

BY_KEY = {o.key: o for o in SCHEMA}
GROUP_TITLES = {
    "capture": "Capture",
    "dissect": "Dissection",
    "analysis": "Analysis",
    "display": "Display",
    "mcp": "Agents (MCP)",
}


def config_dir() -> Path:
    override = os.environ.get("ARBITER_CONFIG_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / "Arbiter"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Arbiter"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "arbiter"


def parse_ids(value: Any) -> list[int]:
    if isinstance(value, str):
        value = [v for v in value.replace(",", " ").split() if v]
    out = []
    for v in value or []:
        try:
            out.append(v if isinstance(v, int) else int(str(v), 16))
        except ValueError as exc:
            raise ValueError(f"{v!r} is not a hex id") from exc
    for v in out:
        if not 0 <= v <= 0x1FFFFFFF:
            raise ValueError(f"id 0x{v:X} is outside the 29-bit range")
    return out


def _fmt(v: float | None) -> str:
    if v is None:
        return "?"
    return str(int(v)) if float(v).is_integer() else f"{v:g}"


DECODE_AS_PROTOCOLS = ("isotp", "canopen", "j1939", "raw")


def parse_decode_as(text: str) -> dict[int, str]:
    out: dict[int, str] = {}
    for term in text.replace(";", ",").split(","):
        term = term.strip()
        if not term:
            continue
        ident, sep, proto = term.partition("=")
        proto = proto.strip().lower()
        if not sep or proto not in DECODE_AS_PROTOCOLS:
            raise ValueError(
                f"Decode As term {term!r} must look like 7E0=isotp (protocols: {', '.join(DECODE_AS_PROTOCOLS)})"
            )
        try:
            out[int(ident.strip().removeprefix("0x").removeprefix("0X"), 16)] = proto
        except ValueError as exc:
            raise ValueError(f"Decode As id {ident.strip()!r} is not hex") from exc
    return out


def coerce(opt: Option, value: Any) -> Any:
    """Validate and convert a value (possibly a string from the CLI) for an option. Raises ValueError with a readable message."""
    k = opt.kind
    if k == "bool":
        if isinstance(value, str):
            low = value.strip().lower()
            if low not in ("1", "0", "true", "false", "yes", "no", "on", "off"):
                raise ValueError(f"{opt.key} expects true or false")
            value = low in ("1", "true", "yes", "on")
        return bool(value)
    if k in ("int", "float"):
        try:
            num = (
                int(value, 0) if k == "int" and isinstance(value, str) else (int(value) if k == "int" else float(value))
            )
        except (TypeError, ValueError) as exc:
            raise ValueError(f"{opt.key} expects a number") from exc
        if isinstance(num, float) and math.isnan(num):
            raise ValueError(f"{opt.key} cannot be NaN")
        if (opt.minimum is not None and num < opt.minimum) or (opt.maximum is not None and num > opt.maximum):
            raise ValueError(f"{opt.key} must be between {_fmt(opt.minimum)} and {_fmt(opt.maximum)}")
        return num
    if k == "choice":
        if value not in opt.choices:
            raise ValueError(f"{opt.key} must be one of {', '.join(opt.choices)}")
        return value
    if k == "idlist":
        return parse_ids(value)
    if opt.key == "dissect.decode_as":
        parse_decode_as(str(value or ""))
        return str(value or "").strip()
    if k == "pathlist":
        if isinstance(value, str):
            value = [v for v in value.split(os.pathsep) if v]
        return [str(v) for v in value or []]
    return "" if value is None else str(value)


@dataclass
class Settings:
    values: dict[str, Any] = field(default_factory=lambda: {o.key: _copy(o.default) for o in SCHEMA})
    path: Path | None = None
    _subs: list[Callable[[str, Any], None]] = field(default_factory=list, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    # What this process last wrote to or read from the file. A reload applies only keys that differ from it, so a stale
    # file (a save that Windows refused while something held the file open) can never undo a newer in-memory change.
    _disk: dict[str, Any] = field(default_factory=dict, repr=False)

    def get(self, key: str) -> Any:
        if key not in BY_KEY:
            raise KeyError(f"unknown setting {key!r}")
        with self._lock:
            return _copy(self.values[key])

    def set(self, key: str, value: Any, persist: bool = True) -> Any:
        if key not in BY_KEY:
            raise KeyError(f"unknown setting {key!r}")
        clean = coerce(BY_KEY[key], value)
        with self._lock:
            changed = self.values.get(key) != clean
            self.values[key] = clean
            if persist and changed:
                self.save()
            subs = list(self._subs)
        if changed:
            for cb in subs:
                try:
                    cb(key, _copy(clean))
                except Exception:  # a broken listener must never break the caller
                    pass
        return clean

    def reset(self, key: str | None = None) -> None:
        for opt in SCHEMA if key is None else (BY_KEY[key],):
            self.set(opt.key, _copy(opt.default))

    def subscribe(self, callback: Callable[[str, Any], None]) -> Callable[[], None]:
        with self._lock:
            self._subs.append(callback)

        def unsubscribe() -> None:
            with self._lock:
                if callback in self._subs:
                    self._subs.remove(callback)

        return unsubscribe

    def as_dict(self) -> dict[str, Any]:
        with self._lock:
            return {k: _copy(v) for k, v in self.values.items()}

    def save(self) -> None:
        if self.path is None:
            return
        snapshot = self.as_dict()
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(snapshot, indent=2, sort_keys=True), encoding="utf-8")
            for attempt in range(20):
                try:
                    os.replace(tmp, self.path)
                    break
                except PermissionError:
                    # Windows refuses to replace a file another process (a reader, an antivirus scan) has open.
                    if attempt == 19:
                        raise
                    time.sleep(0.025)
        except OSError:
            return  # read-only home or full disk: keep running with in-memory values
        with self._lock:
            self._disk = snapshot

    def apply_external(self, raw: dict[str, Any]) -> list[str]:
        """Apply a settings file another process wrote. Only keys whose file value changed since this process last saw
        the file are applied, without saving them back. Unknown keys and invalid values are ignored. Returns the keys
        that changed."""
        changed = []
        for k, v in raw.items():
            if k not in BY_KEY:
                continue
            try:
                clean = coerce(BY_KEY[k], v)
            except (ValueError, TypeError):
                continue
            with self._lock:
                if k in self._disk and self._disk[k] == clean:
                    continue
                self._disk[k] = _copy(clean)
            if self.get(k) != clean:
                self.set(k, clean, persist=False)
                changed.append(k)
        return changed

    @classmethod
    def load(cls, path: Path | None = None) -> Settings:
        """Load settings, ignoring unknown keys and replacing invalid values with defaults so a corrupt file never blocks startup."""
        path = path or config_dir() / "settings.json"
        s = cls(path=path)
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return s
        if isinstance(raw, dict):
            for key, value in raw.items():
                if key in BY_KEY:
                    try:
                        s.values[key] = coerce(BY_KEY[key], value)
                        s._disk[key] = _copy(s.values[key])
                    except (ValueError, TypeError):
                        pass
        return s


def _copy(v: Any) -> Any:
    return list(v) if isinstance(v, list) else v


_GLOBAL: Settings | None = None


def settings() -> Settings:
    global _GLOBAL
    if _GLOBAL is None:
        _GLOBAL = Settings.load()
    return _GLOBAL


def use(s: Settings) -> None:
    global _GLOBAL
    _GLOBAL = s
