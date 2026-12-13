"""Repeatable performance baseline: python scripts/bench.py"""

from __future__ import annotations

import gc
import subprocess
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path

from arbiter.core import formats
from arbiter.core.capture import CaptureStore
from arbiter.core.sources.simulator import VehicleSimulator

N = 300_000


def main() -> None:
    sim = VehicleSimulator(seed=11)
    frames = []
    while len(frames) < N:
        frames.extend(sim.generate(30.0))
    frames = frames[:N]
    tmp = Path(tempfile.mkdtemp())
    gc.collect()
    tracemalloc.start()
    store = CaptureStore()
    store.extend(frames)
    cur, _ = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    print(f"store memory: {cur / N:.0f} bytes/frame (incl. frames, summaries, engine state)")
    for ext in (".log", ".pcapng", ".asc", ".csv"):
        p = tmp / f"b{ext}"
        formats.save(p, frames)
        t = time.perf_counter()
        n = sum(1 for _ in formats.load(p))
        parse = time.perf_counter() - t
        t = time.perf_counter()
        CaptureStore.from_file(p)
        full = time.perf_counter() - t
        print(f"{ext:8} parse {n / parse:>10,.0f} frames/s   open (parse + dissect) {n / full:>10,.0f} frames/s")
    t = time.perf_counter()
    subprocess.run([sys.executable, "-m", "arbiter.cli", "--version"], capture_output=True, check=True)
    print(f"cli --version: {(time.perf_counter() - t) * 1000:.0f} ms")


if __name__ == "__main__":
    main()
