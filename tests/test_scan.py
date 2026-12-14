from __future__ import annotations

import pytest

from arbiter.core.scan import DiagnosticScanner, ScanConfig, ScanError, full_scan, id_range
from arbiter.core.sources.base import Source
from arbiter.core.sources.simulator import VehicleSimulator


def make_scanner(**sim_kw):
    sim = VehicleSimulator(
        seed=sim_kw.pop("seed", 5), drive=False, diagnostics=sim_kw.pop("diagnostics", False), **sim_kw
    )
    sim.open()
    return sim, DiagnosticScanner(sim, ScanConfig(rate=5000, timeout=0.04)).arm()


def test_discovers_the_three_ecus():
    _sim, sc = make_scanner()
    ecus = sc.discover_ecus(range(0x730, 0x7F0))
    assert sorted(r.request_id for r in ecus) == [0x737, 0x7DF, 0x7E0]
    pairs = {r.request_id: r.response_id for r in ecus}
    assert pairs[0x7E0] == 0x7E8 and pairs[0x737] == 0x73F


@pytest.mark.parametrize("seed,attack", [(1, "none"), (7, "fuzzy"), (23, "injection")])
def test_discovery_has_no_false_positives(seed, attack):
    _sim, sc = make_scanner(seed=seed, diagnostics=True, attack=attack)
    ecus = sc.discover_ecus(range(0x730, 0x7F0))
    assert sorted(r.request_id for r in ecus) == [0x737, 0x7DF, 0x7E0]


def test_discovers_services_skipping_writes_by_default():
    _sim, sc = make_scanner()
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)) if r.request_id == 0x7E0)
    svcs = {s.service for s in sc.discover_services(main)}
    assert {0x10, 0x19, 0x22, 0x3E} <= svcs
    assert 0x27 not in svcs and 0x2E not in svcs  # write services skipped
    all_svcs = sc.discover_services(main, services=[0x27, 0x2E, 0x14, 0x85])
    assert {s.service for s in all_svcs if s.supported} >= {0x27, 0x14, 0x85}


def test_discovers_undocumented_dids():
    _sim, sc = make_scanner()
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    dids = {d.did: d.text for d in sc.discover_dids(main, 0xF180, 0xF1FF)}
    assert dids[0xF190] == "1G1ZT53826F109149" and dids[0xF195] == "SW-2.4.1" and 0xF187 in dids
    body = next(r for r in sc.discover_ecus(range(0x737, 0x738)))
    body_dids = {d.did for d in sc.discover_dids(body, 0x0100, 0x0110)}
    assert 0x0102 in body_dids  # undocumented OEM identifier outside the standard range


def test_discovers_sessions_and_restores_default():
    sim, sc = make_scanner()
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    assert sc.discover_sessions(main) == [1, 2, 3, 4, 5, 6, 7]
    assert sim._session == 1  # left in the default session


def test_full_scan_report_shape():
    _sim, sc = make_scanner(diagnostics=False)
    report = full_scan(sc, ids=range(0x730, 0x7F0), did_range=(0xF180, 0xF1A0))
    d = report.to_dict()
    assert len(d["responders"]) == 3
    assert "0x7E0" in d["services"] and "0x7E0" in d["data_identifiers"]
    assert any(s["service"] == "0x22" for s in d["services"]["0x7E0"])


def test_scanner_guards():
    sim = VehicleSimulator(drive=False)
    sim.open()
    with pytest.raises(ScanError, match="not armed"):
        DiagnosticScanner(sim).request(0x7E0, b"\x3e\x00")

    class Listen(Source):
        kind, virtual, can_send = "lo", True, False

    with pytest.raises(ScanError, match="cannot transmit"):
        DiagnosticScanner(Listen("lo"))

    class Physical(Source):
        kind, virtual, can_send = "hw", False, True

        def send(self, frame):
            pass

    with pytest.raises(ScanError, match="physical"):
        DiagnosticScanner(Physical("hw"))
    assert DiagnosticScanner(Physical("hw"), confirm_physical=True).arm()


def test_stop_halts_discovery():
    _sim, sc = make_scanner()
    sc.stop()
    assert sc.discover_ecus(range(0x700, 0x7F8)) == []


def test_id_range_parsing():
    assert list(id_range("7E0-7E3")) == [0x7E0, 0x7E1, 0x7E2, 0x7E3]
    assert list(id_range("0x123")) == [0x123]
    with pytest.raises(ScanError):
        list(id_range("7FF-700"))


def test_did_range_width_guard():
    from arbiter.mcp.workspace import Workspace, WorkspaceError

    ws = Workspace(allow_scan=True)
    with pytest.raises(WorkspaceError, match="too wide"):
        ws.scan_diagnostics("sim:", did_start=0, did_end=0x5000)
    ws2 = Workspace()
    with pytest.raises(WorkspaceError, match="disabled"):
        ws2.scan_diagnostics("sim:")


def test_service_scan_via_service_layer():
    from arbiter.core.service import scan_diagnostics

    report = scan_diagnostics("sim:?drive=0&diag=0", ids="730-7F0", did_range=(0xF180, 0xF1A0), rate=4000)
    assert [r["request_id"] for r in report["responders"]] == ["0x737", "0x7DF", "0x7E0"]
    assert any(s["service"] == "0x22" for s in report["services"]["0x7E0"])


def test_scan_pauses_a_running_live_capture(tmp_path):
    """Scanning a capture_id probes that session's source with its reader paused, so responses are not stolen."""
    import time

    from arbiter.mcp.workspace import Workspace

    ws = Workspace([str(tmp_path)], allow_scan=True)
    try:
        live = ws.start_live("sim:?drive=0&diag=0")
        cid = live["capture_id"]
        time.sleep(0.3)
        report = ws.scan_diagnostics(cid, ids="730-7F0", did_start=0xF180, did_end=0xF1A0, rate=4000)
        assert [r["request_id"] for r in report["responders"]] == ["0x737", "0x7DF", "0x7E0"]
        assert ws.entry(cid).session.running  # capture resumed after the scan
    finally:
        ws.shutdown()
