"""Linux SocketCAN raw sockets (PF_CAN / CAN_RAW), including CAN FD and error frames, with kernel receive timestamps."""

from __future__ import annotations

import socket
import struct
import time
from pathlib import Path

from ..frame import CAN_EFF_MASK, Frame
from .base import Source, SourceError

CAN_EFF_FLAG = 0x80000000
CAN_RTR_FLAG = 0x40000000
CAN_ERR_FLAG = 0x20000000
SOL_CAN_RAW = 101
CAN_RAW_ERR_FILTER = 2
CAN_RAW_FD_FRAMES = 5
CAN_ERR_MASK = 0x1FFFFFFF
CANFD_BRS, CANFD_ESI, CANFD_FDF = 0x01, 0x02, 0x04
CAN_MTU, CANFD_MTU = 16, 72
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)
ARPHRD_CAN = 280


def available() -> bool:
    return hasattr(socket, "AF_CAN") and hasattr(socket, "CAN_RAW")


def list_interfaces() -> list[dict]:
    """CAN network interfaces from /sys/class/net (type 280), with state and whether they are virtual."""
    out: list[dict] = []
    root = Path("/sys/class/net")
    if not root.exists():
        return out
    for dev in sorted(root.iterdir()):
        try:
            if int((dev / "type").read_text().strip()) != ARPHRD_CAN:
                continue
            state = (dev / "operstate").read_text().strip()
        except (OSError, ValueError):
            continue
        virtual = not (dev / "device").exists()
        out.append(
            {"uri": f"socketcan:{dev.name}", "name": dev.name, "state": state, "virtual": virtual, "kind": "socketcan"}
        )
    return out


def pack(frame: Frame) -> bytes:
    can_id = frame.arbitration_id & (CAN_EFF_MASK if frame.extended else 0x7FF)
    if frame.extended:
        can_id |= CAN_EFF_FLAG
    if frame.remote:
        can_id |= CAN_RTR_FLAG
    if frame.fd:
        flags = CANFD_FDF | (CANFD_BRS if frame.brs else 0) | (CANFD_ESI if frame.esi else 0)
        return struct.pack("=IBBBB", can_id, len(frame.data), flags, 0, 0) + frame.data.ljust(64, b"\x00")
    length = frame.dlc if frame.remote else len(frame.data)
    return struct.pack("=IBBBB", can_id, length, 0, 0, 0) + frame.data.ljust(8, b"\x00")


def unpack(buf: bytes, timestamp: float, channel: str) -> Frame | None:
    if len(buf) not in (CAN_MTU, CANFD_MTU):
        return None
    raw_id, length, flags = struct.unpack_from("=IBB", buf)
    fd = len(buf) == CANFD_MTU
    length = min(length, 64 if fd else 8)
    data = bytes(buf[8 : 8 + length])
    if raw_id & CAN_ERR_FLAG:
        return Frame(timestamp, raw_id & CAN_ERR_MASK, bytes(buf[8:16]), error=True, channel=channel)
    ext = bool(raw_id & CAN_EFF_FLAG)
    can_id = raw_id & (CAN_EFF_MASK if ext else 0x7FF)
    if raw_id & CAN_RTR_FLAG:
        return Frame(timestamp, can_id, b"", extended=ext, remote=True, dlc=length, channel=channel)
    return Frame(
        timestamp,
        can_id,
        data,
        extended=ext,
        fd=fd,
        brs=bool(flags & CANFD_BRS),
        esi=bool(flags & CANFD_ESI),
        channel=channel,
    )


class SocketCanSource(Source):
    kind = "socketcan"
    can_send = True

    def __init__(self, uri: str, interface: str) -> None:
        super().__init__(uri)
        self.channel = interface
        self.sock: socket.socket | None = None
        self.virtual = not Path(f"/sys/class/net/{interface}/device").exists()

    def open(self) -> None:
        if not available():
            raise SourceError(
                "SocketCAN is only available on Linux; use slcan:, socketcand: or pythoncan: on this platform"
            )
        try:
            s = socket.socket(socket.AF_CAN, socket.SOCK_RAW, socket.CAN_RAW)
        except OSError as exc:
            raise SourceError(f"cannot create a CAN socket: {exc} (is the can module loaded?)") from exc
        try:
            s.setsockopt(SOL_CAN_RAW, CAN_RAW_FD_FRAMES, 1)
        except OSError:
            pass  # kernel without FD: classic frames still work
        try:
            s.setsockopt(SOL_CAN_RAW, CAN_RAW_ERR_FILTER, CAN_ERR_MASK)
            s.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        try:
            s.bind((self.channel,))
        except OSError as exc:
            s.close()
            raise SourceError(
                f"cannot bind to {self.channel}: {exc.strerror or exc}. Is it up? (ip link set up {self.channel})"
            ) from exc
        s.setblocking(False)
        self.sock = s

    def read(self, timeout: float) -> list[Frame]:
        import select

        if self.sock is None:
            raise SourceError("source is not open")
        frames: list[Frame] = []
        try:
            ready, _, _ = select.select([self.sock], [], [], timeout)
        except (OSError, ValueError) as exc:
            raise SourceError(f"{self.channel}: {exc}") from exc
        if not ready:
            return frames
        for _ in range(4096):
            try:
                data, anc, msg_flags, _addr = self.sock.recvmsg(CANFD_MTU, 64)
            except BlockingIOError:
                break
            except OSError as exc:
                if frames:
                    break
                raise SourceError(f"{self.channel}: {exc.strerror or exc} (interface went down?)") from exc
            ts = time.time()
            for level, kind, payload in anc:
                if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS and len(payload) >= 16:
                    sec, nsec = struct.unpack("=qq", payload[:16])
                    ts = sec + nsec / 1e9
            frame = unpack(data, ts, self.channel)
            if frame is not None:
                # MSG_DONTROUTE marks frames that another socket on this host transmitted.
                frame.tx = bool(msg_flags & getattr(socket, "MSG_DONTROUTE", 4))
                frames.append(frame)
        return frames

    def send(self, frame: Frame) -> None:
        if self.sock is None:
            raise SourceError("source is not open")
        if frame.error:
            raise SourceError("error frames cannot be transmitted")
        try:
            self.sock.send(pack(frame))
        except BlockingIOError:
            time.sleep(0.001)
            self.sock.send(pack(frame))
        except OSError as exc:
            raise SourceError(f"send on {self.channel} failed: {exc.strerror or exc}") from exc

    def close(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            finally:
                self.sock = None
