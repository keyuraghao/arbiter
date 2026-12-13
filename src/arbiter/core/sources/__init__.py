"""Capture sources and the URI scheme that names them.

socketcan:can0 (or just can0, vcan0)       Linux SocketCAN
slcan:/dev/ttyACM0?bitrate=500000           LAWICEL serial adapter (COM3 on Windows); add &mode=normal to allow replay
socketcand:192.168.1.20:29536/can0          socketcand daemon on a Linux box
pythoncan:pcan:PCAN_USBBUS1?bitrate=500000  any python-can interface (pcan, kvaser, vector, ixxat, gs_usb, virtual, ...)
sim:?seed=1&level=1&attack=none             built-in virtual vehicle
file:/path/capture.log?speed=1&loop=0       offline replay of a capture file into the viewer
"""

from __future__ import annotations

import sys
from urllib.parse import parse_qs

from .base import Source, SourceError


def _query(rest: str) -> tuple[str, dict[str, str]]:
    path, _, q = rest.partition("?")
    return path, {k: v[-1] for k, v in parse_qs(q, keep_blank_values=True).items()}


def _num(opts: dict[str, str], key: str, default: float, kind=float):
    if key not in opts or opts[key] == "":
        return default
    try:
        return kind(opts[key])
    except ValueError as exc:
        raise SourceError(f"option {key}={opts[key]!r} is not a number") from exc


def open_source(uri: str) -> Source:
    """Create (but do not open) the source named by a URI."""
    uri = uri.strip()
    if not uri:
        raise SourceError("no source given")
    scheme, sep, rest = uri.partition(":")
    if not sep or (len(scheme) == 1 and sys.platform == "win32"):
        scheme, rest = "socketcan", uri
    scheme = scheme.lower()
    path, opts = _query(rest)
    if scheme == "socketcan":
        from .socketcan import SocketCanSource

        return SocketCanSource(uri, path)
    if scheme == "slcan":
        from .slcan import SlcanSource

        return SlcanSource(
            uri,
            path,
            int(_num(opts, "bitrate", 500000, int)),
            int(_num(opts, "baud", 115200, int)),
            listen_only=opts.get("mode", "listen") != "normal",
        )
    if scheme == "socketcand":
        from .socketcand import SocketcandSource

        hostport, _, bus = path.partition("/")
        host, _, port = hostport.rpartition(":")
        if not host:
            host, port = hostport, "29536"
        try:
            return SocketcandSource(uri, host, int(port or 29536), bus or "can0")
        except ValueError as exc:
            raise SourceError(f"bad socketcand port in {uri!r}") from exc
    if scheme == "pythoncan":
        from .pythoncan import PythonCanSource

        iface, _, chan = path.partition(":")
        if not iface:
            raise SourceError("pythoncan: needs interface:channel, e.g. pythoncan:pcan:PCAN_USBBUS1")
        bitrate = opts.get("bitrate")
        return PythonCanSource(
            uri, iface, chan or "0", int(bitrate) if bitrate else None, opts.get("fd") in ("1", "true")
        )
    if scheme == "sim":
        from .simulator import VehicleSimulator

        try:
            return VehicleSimulator(
                uri,
                seed=int(_num(opts, "seed", 1, int)),
                level=int(_num(opts, "level", 1, int)),
                attack=opts.get("attack", "none") or "none",
                diagnostics=opts.get("diag", "1") != "0",
                drive=opts.get("drive", "1") != "0",
            )
        except ValueError as exc:
            raise SourceError(str(exc)) from exc
    if scheme == "file":
        from .playback import FileSource

        return FileSource(uri, path, _num(opts, "speed", 1.0), opts.get("loop", "0") in ("1", "true", "yes"))
    raise SourceError(f"unknown source type {scheme!r}; use socketcan, slcan, socketcand, pythoncan, sim or file")


def list_sources() -> list[dict]:
    """Every source Arbiter can see right now, for the capture dialog and the MCP list_sources tool."""
    out: list[dict] = []
    from . import slcan, socketcan

    out.extend(socketcan.list_interfaces())
    out.extend(slcan.list_ports())
    out.append(
        {"uri": "sim:?seed=1&level=1", "name": "Virtual vehicle", "state": "available", "virtual": True, "kind": "sim"}
    )
    return out


__all__ = ["Source", "SourceError", "list_sources", "open_source"]
