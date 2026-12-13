"""Bridge to python-can, which adds PEAK, Kvaser, Vector, IXXAT, Intrepid, gs_usb and more on Windows and macOS."""

from __future__ import annotations

from typing import Any

from ..frame import Frame
from .base import Source, SourceError


class PythonCanSource(Source):
    kind = "pythoncan"
    can_send = True

    def __init__(self, uri: str, interface: str, channel: str, bitrate: int | None = None, fd: bool = False) -> None:
        super().__init__(uri)
        self.interface, self.chan, self.bitrate, self.fd = interface, channel, bitrate, fd
        self.channel = f"{interface}:{channel}"
        self.virtual = interface == "virtual"
        self.bus: Any = None

    def open(self) -> None:
        try:
            import can
        except ImportError as exc:
            raise SourceError("this adapter needs python-can: pip install 'arbiter-can[hw]'") from exc
        kwargs: dict[str, Any] = {"interface": self.interface, "channel": self.chan, "receive_own_messages": False}
        if self.bitrate:
            kwargs["bitrate"] = self.bitrate
        if self.fd:
            kwargs["fd"] = True
        try:
            self.bus = can.Bus(**kwargs)
        except Exception as exc:  # python-can raises driver-specific types
            raise SourceError(f"python-can {self.interface}:{self.chan}: {exc}") from exc

    def read(self, timeout: float) -> list[Frame]:
        if self.bus is None:
            raise SourceError("source is not open")
        frames = []
        msg = self.bus.recv(timeout)
        while msg is not None:
            frames.append(
                Frame(
                    msg.timestamp,
                    msg.arbitration_id,
                    bytes(msg.data),
                    extended=msg.is_extended_id,
                    remote=msg.is_remote_frame,
                    error=msg.is_error_frame,
                    fd=msg.is_fd,
                    brs=msg.bitrate_switch,
                    esi=msg.error_state_indicator,
                    channel=self.channel,
                    dlc=msg.dlc if msg.is_remote_frame else -1,
                )
            )
            if len(frames) >= 4096:
                break
            msg = self.bus.recv(0)
        return frames

    def send(self, frame: Frame) -> None:
        import can

        if self.bus is None:
            raise SourceError("source is not open")
        self.bus.send(
            can.Message(
                arbitration_id=frame.arbitration_id,
                data=frame.data,
                is_extended_id=frame.extended,
                is_remote_frame=frame.remote,
                is_fd=frame.fd,
                bitrate_switch=frame.brs,
                dlc=frame.dlc,
            )
        )

    def close(self) -> None:
        if self.bus is not None:
            try:
                self.bus.shutdown()
            finally:
                self.bus = None
