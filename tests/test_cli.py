from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from arbiter.cli import app

runner = CliRunner()


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    p = tmp_path_factory.mktemp("cli") / "sim.pcapng"
    r = runner.invoke(app, ["simulate", "-o", str(p), "--seconds", "25", "--seed", "3"])
    assert r.exit_code == 0, r.output
    return p


def ok(args):
    r = runner.invoke(app, args)
    assert r.exit_code == 0, r.output
    return r.stdout


def test_version():
    assert "arbiter" in ok(["--version"])


def test_read_filter_and_json(capture):
    out = ok(["read", str(capture), "-Y", "uds.nrc", "--json"])
    rows = [json.loads(x) for x in out.strip().splitlines() if x.startswith("{")]
    assert rows and all("NRC" in r["info"] for r in rows)
    tree = ok(["read", str(capture), "-Y", "obd.vin", "-V", "-c", "1", "--json"])
    assert "1G1ZT53826F109149" in tree


def test_analysis_commands(capture, tmp_path):
    stats = json.loads(ok(["stats", str(capture), "--json"]))
    assert stats["ids"] > 20 and 0 < stats["busload_avg_pct"] < 100
    inf = json.loads(ok(["infer", str(capture), "--id", "1A0", "--json", "--dbc", str(tmp_path / "i.dbc")]))
    assert any(f["kind"] == "checksum" for f in inf[0]["fields"]) and (tmp_path / "i.dbc").read_text().startswith(
        "VERSION"
    )
    corr = json.loads(ok(["correlate", str(capture), "--obd-pid", "0C", "--json"]))
    assert corr["candidates"][0]["id"] == "0x110"
    assert json.loads(ok(["fingerprint", str(capture), "--json"]))["c0f"]["MainID"]
    ex = json.loads(ok(["expert", str(capture), "--json", "--severity", "chat"]))
    assert "summary" in ex
    tx = json.loads(ok(["transactions", str(capture), "--json"]))
    assert tx and tx[0]["outcome"]


def test_convert_and_diff(capture, tmp_path):
    out = tmp_path / "only_diag.log"
    ok(["convert", str(capture), str(out), "-Y", "obd || uds"])
    assert out.read_text().count("\n") > 5
    base = tmp_path / "b.log"
    act = tmp_path / "a.log"
    ok(["convert", str(capture), str(base), "-Y", "frame.time < 0"])  # empty is fine
    ok(["convert", str(capture), str(act)])
    ok(["diff", str(capture), str(act), "--json"])


def test_errors_are_friendly(capture, tmp_path):
    r = runner.invoke(app, ["read", str(tmp_path / "missing.log")])
    assert r.exit_code == 2 and "does not exist" in r.output
    r = runner.invoke(app, ["read", str(capture), "-Y", "can.id = 1"])
    assert r.exit_code == 2 and "use ==" in r.output
    r = runner.invoke(app, ["config", "set", "capture.bitrate", "3"])
    assert r.exit_code == 2 and "between" in r.output
    r = runner.invoke(app, ["simulate", "--attack", "nuke"])
    assert r.exit_code == 2


def test_config_roundtrip():
    ok(["config", "set", "capture.bitrate", "250000"])
    assert ok(["config", "get", "capture.bitrate"]).strip() == "250000"
    ok(["config", "reset", "capture.bitrate"])
    assert ok(["config", "get", "capture.bitrate"]).strip() == "500000"


def test_protocol_commands(tmp_path):
    p = tmp_path / "p.json"
    ok(["protocol", "new", str(p), "--name", "acme"])
    assert "acme.speed" in ok(["protocol", "validate", str(p)])
    ok(["protocol", "add", str(p)])
    assert str(p.resolve()) in json.loads(ok(["config", "get", "dissect.protocol_files"]))


def test_vin_dtc_fields():
    assert "Chevrolet" in ok(["vin", "1G1ZT53826F109149"])
    assert "P0068" in ok(["dtc", "0068"])
    assert "uds.nrc" in ok(["fields", "uds."])


def test_replay_requires_confirmation(capture):
    r = runner.invoke(app, ["replay", str(capture), "sim:", "--end", "50"], input="n\n")
    assert r.exit_code == 1
    r = runner.invoke(app, ["replay", str(capture), "sim:", "--end", "50", "--speed", "0", "--arm"])
    assert r.exit_code == 0 and "50 frames replayed" in r.output


def test_read_fields_csv(capture):
    out = (
        ok(["read", str(capture), "-Y", "obd.pid == 0x0c && obd.reply", "-e", "can.id,obd.value"]).strip().splitlines()
    )
    assert out[0] == "can.id,obd.value" and all(r.startswith("0x7E8,") for r in out[1:]) and len(out) > 3
    r = runner.invoke(app, ["read", str(capture), "-e", "can.nope"])
    assert r.exit_code == 2 and "unknown field" in r.output
