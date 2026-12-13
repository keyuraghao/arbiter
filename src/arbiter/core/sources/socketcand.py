"""socketcand TCP client (github.com/linux-can/socketcand): reach a Linux box's CAN interfaces from any OS, as Kayak does."""

from __future__ import annotations

import re
import socket
import time

from ..frame import Frame
from .base import Source, SourceError

# < frame <id> <sec>.<usec> <data> >   and   < fdframe <id> <sec>.<usec> <flags> <data> >  (only fdframe carries flags)
FRAME_RE = re.compile(r"<\s*frame\s+([0-9A-Fa-f]+)\s+(\d+)\.(\d+)\s*([0-9A-Fa-f]*)\s*>")
FDFRAME_RE = re.compile(r"<\s*fdframe\s+([0-9A-Fa-f]+)\s+(\d+)\.(\d+)\s+(\d+)\s*([0-9A-Fa-f]*)\s*>")
ERROR_RE = re.compile(r"<\s*error\s+(.*?)\s*>")


def parse_messages(buf: str, channel: str) -> tuple[list[Frame], str, list[str]]:
    """Parse complete `< ... >` messages from the buffer; returns frames, the unconsumed tail and any error messages."""
    frames: list[Frame] = []
    errors: list[str] = []
    while True:
        start = buf.find("<")
        end = buf.find(">", start)
        if start < 0 or end < 0:
            return frames, buf[start:] if start >= 0 else "", errors
        msg = buf[start : end + 1]
        buf = buf[end + 1 :]
        m = FRAME_RE.match(msg)
        fdm = None if m else FDFRAME_RE.match(msg)
        if m or fdm:
            g = (m or fdm).groups()  # type: ignore[union-attr]
            ident, sec, usec = g[0], g[1], g[2]
            flags = int(g[3]) if fdm else 0
            hexdata = g[4] if fdm else g[3]
            if len(hexdata) % 2 or len(hexdata) > 128:
                continue
            data = bytes.fromhex(hexdata)
            frames.append(
                Frame(
                    float(f"{sec}.{usec}"),
                    int(ident, 16),
                    data,
                    extended=len(ident) > 3,
                    fd=bool(fdm) or len(data) > 8,
                    brs=bool(flags & 1),
                    esi=bool(flags & 2),
                    channel=channel,
                )
            )
            continue
        e = ERROR_RE.match(msg)
        if e:
            errors.append(e.group(1))


class SocketcandSource(Source):
    kind = "socketcand"
    can_send = True

    def __init__(self, uri: str, host: str, port: int, bus: str) -> None:
        super().__init__(uri)
        self.host, self.port, self.bus = host, port, bus
        self.channel = f"{host}/{bus}"
        self.sock: socket.socket | None = None
        self._buf = ""

    def _expect(self, token: str, timeout: float = 3.0) -> None:
        assert self.sock is not None
        deadline = time.monotonic() + timeout
        while token not in self._buf:
            if time.monotonic() > deadline:
                raise SourceError(
                    f"socketcand at {self.host}:{self.port} did not answer {token!r} (got {self._buf[-80:]!r})"
                )
            self.sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                chunk = self.sock.recv(4096)
            except TimeoutError:
                continue
            if not chunk:
                raise SourceError("socketcand closed the connection")
            self._buf += chunk.decode("ascii", "replace")
        self._buf = self._buf.split(token, 1)[1]

    def open(self) -> None:
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=5)
        except OSError as exc:
            raise SourceError(f"cannot reach socketcand at {self.host}:{self.port}: {exc}") from exc
        self._expect("< hi >")
        self.sock.sendall(f"< open {self.bus} >".encode())
        self._expect("< ok >")
        self.sock.sendall(b"< rawmode >")
        self._expect("< ok >")
        self.sock.settimeout(0)

    def read(self, timeout: float) -> list[Frame]:
        import select

        if self.sock is None:
            raise SourceError("source is not open")
        ready, _, _ = select.select([self.sock], [], [], timeout)
        if ready:
            try:
                chunk = self.sock.recv(65536)
            except BlockingIOError:
                chunk = b"-"
            except OSError as exc:
                raise SourceError(f"socketcand: {exc}") from exc
            if not chunk:
                raise SourceError("socketcand closed the connection")
            if chunk != b"-":
                self._buf += chunk.decode("ascii", "replace")
        frames, self._buf, errors = parse_messages(self._buf, self.channel)
        if len(self._buf) > 65536:
            self._buf = ""
        if errors and not frames:
            raise SourceError("socketcand: " + "; ".join(errors))
        return frames

    def send(self, frame: Frame) -> None:
        if self.sock is None:
            raise SourceError("source is not open")
        ident = f"{frame.arbitration_id:08X}" if frame.extended else f"{frame.arbitration_id:03X}"
        msg = f"< send {ident} {len(frame.data)} {' '.join(f'{b:02X}' for b in frame.data)} >".replace("  >", " >")
        self.sock.sendall(msg.encode())

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None
