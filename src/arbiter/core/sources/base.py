"""The source interface every capture backend implements."""

from __future__ import annotations

from ..frame import Frame


class SourceError(RuntimeError):
    pass


class Source:
    """A bus or bus-like feed. `read` returns whatever arrived within `timeout` seconds (possibly nothing)."""

    kind = "source"
    virtual = False  # True when sending cannot reach a physical vehicle bus
    can_send = False

    def __init__(self, uri: str) -> None:
        self.uri = uri
        self.channel = uri

    def open(self) -> None:
        pass

    def read(self, timeout: float) -> list[Frame]:
        raise NotImplementedError

    def send(self, frame: Frame) -> None:
        raise SourceError(f"{self.kind} sources cannot transmit")

    def close(self) -> None:
        pass

    def describe(self) -> str:
        return self.uri

    def __enter__(self) -> Source:
        self.open()
        return self

    def __exit__(self, *exc) -> None:
        self.close()
