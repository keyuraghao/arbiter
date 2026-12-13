"""Local bridge between a running Arbiter window and agents (MCP) on the same machine.

The GUI listens on 127.0.0.1 on a random port and writes the port and a random token to a file in the user's config directory with owner-only permissions. A client must present the token, so only the same user can attach. Messages are JSON lines.
"""

from __future__ import annotations

import json
import os
import secrets
import socket
import socketserver
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from ..core.settings import config_dir

Handler = Callable[[str, dict[str, Any]], Any]


def endpoint_file() -> Path:
    return config_dir() / "gui-bridge.json"


class BridgeServer:
    def __init__(self, handler: Handler) -> None:
        self.handler = handler
        self.token = secrets.token_hex(24)
        outer = self

        class _Req(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                authed = False
                for raw in self.rfile:
                    try:
                        msg = json.loads(raw)
                    except ValueError:
                        break
                    if not authed:
                        if not isinstance(msg, dict) or not secrets.compare_digest(
                            str(msg.get("token", "")), outer.token
                        ):
                            self._send({"ok": False, "error": "bad token"})
                            break
                        authed = True
                        self._send({"ok": True, "result": "hello"})
                        continue
                    try:
                        result = outer.handler(str(msg.get("cmd", "")), msg.get("args") or {})
                        self._send({"ok": True, "result": result})
                    except Exception as exc:
                        self._send({"ok": False, "error": f"{type(exc).__name__}: {exc}"})

            def _send(self, obj: dict) -> None:
                self.wfile.write((json.dumps(obj, default=str) + "\n").encode())
                self.wfile.flush()

        class _Srv(socketserver.ThreadingTCPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = _Srv(("127.0.0.1", 0), _Req)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, name="gui-bridge", daemon=True)

    def start(self) -> None:
        path = endpoint_file()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"port": self.port, "token": self.token, "pid": os.getpid()}, fh)
        os.replace(tmp, path)
        self._thread.start()

    def stop(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        try:
            data = json.loads(endpoint_file().read_text())
            if data.get("token") == self.token:
                endpoint_file().unlink()
        except (OSError, ValueError):
            pass


class BridgeClient:
    def __init__(self, timeout: float = 10.0) -> None:
        self.timeout = timeout
        self.sock: socket.socket | None = None
        self._file: Any = None
        self._lock = threading.Lock()

    def connect(self) -> bool:
        try:
            info = json.loads(endpoint_file().read_text(encoding="utf-8"))
            s = socket.create_connection(("127.0.0.1", int(info["port"])), timeout=self.timeout)
        except (OSError, ValueError, KeyError):
            return False
        self.sock = s
        self._file = s.makefile("rwb")
        try:
            reply = self._roundtrip({"token": info["token"]})
        except (OSError, ValueError):
            self.close()
            return False
        if not reply.get("ok"):
            self.close()
            return False
        return True

    def _roundtrip(self, msg: dict) -> dict:
        assert self._file is not None
        self._file.write((json.dumps(msg) + "\n").encode())
        self._file.flush()
        line = self._file.readline()
        if not line:
            raise OSError("bridge closed")
        return json.loads(line)

    def call(self, cmd: str, **args: Any) -> Any:
        with self._lock:
            if self.sock is None and not self.connect():
                raise ConnectionError(
                    "no Arbiter window is running (start arbiter-gui, or enable Agents > GUI bridge in Settings)"
                )
            try:
                reply = self._roundtrip({"cmd": cmd, "args": args})
            except (OSError, ValueError) as exc:
                self.close()
                raise ConnectionError(f"lost the connection to the Arbiter window: {exc}") from exc
        if not reply.get("ok"):
            raise RuntimeError(reply.get("error", "bridge error"))
        return reply.get("result")

    def close(self) -> None:
        try:
            if self._file is not None:
                self._file.close()
            if self.sock is not None:
                self.sock.close()
        finally:
            self._file, self.sock = None, None
