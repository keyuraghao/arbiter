from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from arbiter.core import settings as settings_mod


@pytest.fixture(autouse=True)
def isolated_settings(tmp_path, monkeypatch):
    """Every test gets its own settings file so nothing touches the user's real configuration."""
    monkeypatch.setenv("ARBITER_CONFIG_DIR", str(tmp_path / "cfg"))
    s = settings_mod.Settings.load(tmp_path / "cfg" / "settings.json")
    settings_mod.use(s)
    yield s
    settings_mod.use(None)  # type: ignore[arg-type]


@pytest.fixture(scope="session")
def sim_frames():
    from arbiter.core.sources.simulator import VehicleSimulator

    sim = VehicleSimulator(seed=7)
    return sim, sim.generate(40.0)


@pytest.fixture
def sim_store(sim_frames):
    from arbiter.core.capture import CaptureStore

    st = CaptureStore()
    st.extend(sim_frames[1])
    return st


def _netns_ok() -> bool:
    if not sys.platform.startswith("linux") or shutil.which("unshare") is None or shutil.which("ip") is None:
        return False
    r = subprocess.run(
        ["unshare", "-rn", "sh", "-c", "ip link add vcan0 type vcan && ip link set up vcan0"], capture_output=True
    )
    return r.returncode == 0


NETNS = _netns_ok()
needs_vcan = pytest.mark.skipif(not NETNS, reason="needs unprivileged network namespaces and the vcan module")


def run_in_netns(code: str, timeout: float = 60) -> subprocess.CompletedProcess:
    """Run Python code inside a fresh network namespace that has vcan0 up."""
    script = f'ip link add vcan0 type vcan && ip link set up vcan0 && exec {sys.executable} -c "$CODE"'
    env = dict(os.environ, CODE=code, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
    return subprocess.run(
        ["unshare", "-rn", "sh", "-c", script], capture_output=True, text=True, timeout=timeout, env=env
    )
