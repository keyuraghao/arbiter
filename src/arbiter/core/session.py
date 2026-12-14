"""A live capture: a background thread moving frames from a source into a store, with rate and error reporting."""

from __future__ import annotations

import threading
import time
from collections import deque
from collections.abc import Callable

from .capture import CaptureStore
from .sources import Source, SourceError, open_source


class CaptureSession:
    def __init__(
        self,
        source: Source | str,
        store: CaptureStore,
        on_error: Callable[[str], None] | None = None,
        max_seconds: float | None = None,
        max_frames: int | None = None,
    ) -> None:
        self.source = open_source(source) if isinstance(source, str) else source
        self.store = store
        self.on_error = on_error
        self.max_seconds, self.max_frames = max_seconds, max_frames
        self.error = ""
        self.received = 0
        self.started = 0.0
        self._stop = threading.Event()
        self._paused = threading.Event()
        self._idle = threading.Event()
        self._idle.set()
        self._thread: threading.Thread | None = None
        self._rate: deque[tuple[float, int]] = deque(maxlen=50)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> CaptureSession:
        self.source.open()  # raise here, in the caller's thread, so failures surface immediately
        self.started = time.time()
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name=f"capture:{self.source.uri}", daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        try:
            while not self._stop.is_set():
                if self._paused.is_set():
                    self._idle.set()
                    self._stop.wait(0.02)
                    continue
                self._idle.clear()
                frames = self.source.read(0.05)
                if frames:
                    self.received += self.store.extend(frames)
                    self._rate.append((time.time(), self.received))
                if self.max_seconds is not None and time.time() - self.started >= self.max_seconds:
                    break
                if self.max_frames is not None and self.received >= self.max_frames:
                    break
                if getattr(self.source, "finished", False):
                    break
        except SourceError as exc:
            self.error = str(exc)
            if self.on_error:
                self.on_error(self.error)
        except Exception as exc:  # keep the app alive whatever a driver throws
            self.error = f"{type(exc).__name__}: {exc}"
            if self.on_error:
                self.on_error(self.error)
        finally:
            try:
                self.source.close()
            except Exception:
                pass

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout)

    def pause(self, timeout: float = 2.0) -> bool:
        """Stop reading the source but keep it open, so another consumer (a scan) can use it exclusively. Returns True once the reader is idle."""
        self._paused.set()
        return self._idle.wait(timeout)

    def resume(self) -> None:
        self._paused.clear()

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)

    def rate(self) -> float:
        """Frames per second over the last couple of seconds."""
        now = time.time()
        pts = [(t, n) for t, n in self._rate if now - t <= 2.0]
        if len(pts) < 2:
            return 0.0
        (t0, n0), (t1, n1) = pts[0], pts[-1]
        return (n1 - n0) / (t1 - t0) if t1 > t0 else 0.0
