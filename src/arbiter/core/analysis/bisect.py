"""Replay bisection: the halving method of Figure 5-6 as a guided session.

Start with a recording that reproduces an action when replayed. Each step replays one half; you answer whether the action happened. The range halves until only a few frames remain, then the session reports the ids inside it.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field

from ..frame import Frame


@dataclass
class BisectSession:
    frames: Sequence[Frame]
    stop_at: int = 8
    lo: int = 0
    hi: int = 0
    history: list[tuple[int, int, bool]] = field(default_factory=list)
    _trying: tuple[int, int] | None = None

    def __post_init__(self) -> None:
        if not self.frames:
            raise ValueError("bisection needs a non-empty recording")
        self.hi = len(self.frames)

    @property
    def done(self) -> bool:
        return self.hi - self.lo <= self.stop_at

    def next_range(self) -> tuple[int, int]:
        """The half to replay next (first half first)."""
        if self.done:
            return self.lo, self.hi
        mid = (self.lo + self.hi) // 2
        self._trying = (self.lo, mid)
        return self._trying

    def answer(self, reproduced: bool) -> tuple[int, int]:
        """Record whether replaying `next_range()` reproduced the action; returns the new search range."""
        if self._trying is None:
            raise ValueError("call next_range() before answer()")
        lo, mid = self._trying
        self.history.append((lo, mid, reproduced))
        if reproduced:
            self.hi = mid
        else:
            self.lo = mid
        self._trying = None
        return self.lo, self.hi

    def candidates(self) -> list[tuple[str, int]]:
        ids = Counter(f.id_str() for f in self.frames[self.lo : self.hi])
        return ids.most_common()

    def steps_left(self) -> int:
        n, k = self.hi - self.lo, 0
        while n > self.stop_at:
            n = (n + 1) // 2
            k += 1
        return k
