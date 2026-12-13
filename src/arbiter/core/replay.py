"""Bus replay: put recorded frames back onto a bus, the record-and-playback workflow from Chapter 5 (canplayer, Kayak).

Safety model:
  * A Replayer does nothing until `arm()` is called.
  * Physical buses additionally need `confirm_physical=True`; virtual buses (vcan, the simulator, python-can virtual) do not.
  * A global rate cap (frames per second) applies whatever the recorded timing says.
  * `stop()` halts immediately and is safe to call from any thread.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, replace

from .frame import Frame
from .sources import Source, SourceError


class ReplayError(RuntimeError):
    pass


@dataclass
class ReplayStatus:
    sent: int = 0
    total: int = 0
    loops: int = 0
    running: bool = False
    error: str = ""
    position: int = 0


class Replayer:
    def __init__(
        self,
        frames: Sequence[Frame],
        target: Source,
        speed: float = 1.0,
        loop: bool = False,
        max_rate: float = 2000.0,
        on_sent: Callable[[Frame], None] | None = None,
        on_done: Callable[[ReplayStatus], None] | None = None,
        confirm_physical: bool = False,
    ) -> None:
        if speed < 0:
            raise ReplayError("speed must be 0 (back to back) or positive")
        if max_rate <= 0:
            raise ReplayError("max_rate must be positive")
        self.frames = [f for f in frames if not f.error]
        if not self.frames:
            raise ReplayError("nothing to replay (error frames are never replayed)")
        if not target.can_send:
            raise ReplayError(f"{target.describe()} cannot transmit (listen-only or read-only source)")
        if not target.virtual and not confirm_physical:
            raise ReplayError(f"{target.describe()} is a physical bus; confirm physical replay explicitly to continue")
        self.target, self.speed, self.loop, self.max_rate = target, speed, loop, max_rate
        self.on_sent, self.on_done = on_sent, on_done
        self.status = ReplayStatus(total=len(self.frames))
        self._armed = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def arm(self) -> Replayer:
        self._armed = True
        return self

    def start(self) -> Replayer:
        if not self._armed:
            raise ReplayError("replay is not armed")
        if self._thread is not None and self._thread.is_alive():
            raise ReplayError("replay already running")
        self._stop.clear()
        self.status.running = True
        self._thread = threading.Thread(target=self._run, name="replay", daemon=True)
        self._thread.start()
        return self

    def run(self) -> ReplayStatus:
        """Replay synchronously in the calling thread (CLI)."""
        if not self._armed:
            raise ReplayError("replay is not armed")
        self.status.running = True
        self._run()
        return self.status

    def _run(self) -> None:
        min_gap = 1.0 / self.max_rate
        try:
            while not self._stop.is_set():
                t0_cap = self.frames[0].timestamp
                t0_wall = time.perf_counter()
                prev_due = -1e18
                for k, f in enumerate(self.frames):
                    if self._stop.is_set():
                        break
                    due = t0_wall + ((f.timestamp - t0_cap) / self.speed if self.speed else 0.0)
                    # The rate cap is anchored to the schedule, not to when the OS actually woke us, so coarse sleeps
                    # (macOS, Windows, loaded CI machines) do not silently lower the rate. If we fall more than 50 ms
                    # behind, the schedule is re-based instead of bursting to catch up.
                    due = max(due, prev_due + min_gap)
                    now = time.perf_counter()
                    if now - due > 0.05:
                        t0_wall += now - due
                        due = now
                    prev_due = due
                    while True:
                        wait = due - time.perf_counter()
                        if wait <= 0 or self._stop.is_set():
                            break
                        # sleep coarse, then spin the last half millisecond for accurate inter-frame gaps
                        time.sleep(wait - 0.0005 if wait > 0.002 else 0)
                    if self._stop.is_set():
                        break
                    out = replace(f, tx=True, meta=None)
                    self.target.send(out)
                    self.status.sent += 1
                    self.status.position = k
                    if self.on_sent:
                        self.on_sent(out)
                self.status.loops += 1
                if not self.loop:
                    break
        except SourceError as exc:
            self.status.error = str(exc)
        finally:
            self.status.running = False
            self._armed = False  # every replay needs a fresh arm
            if self.on_done:
                self.on_done(self.status)

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(2.0)

    def wait(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout)


def select_range(frames: Sequence[Frame], start: int = 0, end: int | None = None) -> list[Frame]:
    """Kayak-style in/out points: frames[start:end] (end exclusive)."""
    return list(frames[start:end])
