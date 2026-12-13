"""Offline replay: play a capture file into the viewer as if it were live, at real speed or any multiple."""

from __future__ import annotations

import time
from dataclasses import replace

from .. import formats
from ..frame import Frame
from .base import Source, SourceError


class FileSource(Source):
    kind = "file"
    virtual = True

    def __init__(self, uri: str, path: str, speed: float = 1.0, loop: bool = False) -> None:
        super().__init__(uri)
        if speed < 0:
            raise SourceError("speed must be 0 (as fast as possible) or positive")
        self.path, self.speed, self.loop = path, speed, loop
        self.channel = path
        self._frames: list[Frame] = []
        self._pos = 0
        self._t0_wall = 0.0
        self._t0_cap = 0.0
        self._offset = 0.0
        self.finished = False

    def open(self) -> None:
        try:
            self._frames = list(formats.load(self.path))
        except (OSError, ValueError) as exc:
            raise SourceError(f"cannot read {self.path}: {exc}") from exc
        if not self._frames:
            raise SourceError(f"{self.path} contains no frames")
        self._restart()

    def _restart(self) -> None:
        self._pos = 0
        self._t0_wall = time.time()
        self._t0_cap = self._frames[0].timestamp

    def read(self, timeout: float) -> list[Frame]:
        if self.finished:
            time.sleep(timeout)
            return []
        out: list[Frame] = []
        deadline = time.time() + timeout
        while True:
            now = time.time()
            while self._pos < len(self._frames):
                f = self._frames[self._pos]
                due = self._t0_wall + ((f.timestamp - self._t0_cap) / self.speed if self.speed else 0)
                if due > now:
                    break
                out.append(replace(f, timestamp=due if self.speed else now, meta=None))
                self._pos += 1
                if len(out) >= 8192:
                    return out
            if self._pos >= len(self._frames):
                if self.loop:
                    self._restart()
                else:
                    self.finished = True
                return out
            if out or now >= deadline:
                return out
            time.sleep(min(0.002, max(0.0, deadline - now)))

    @property
    def progress(self) -> float:
        return self._pos / len(self._frames) if self._frames else 0.0
