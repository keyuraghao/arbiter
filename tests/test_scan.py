from __future__ import annotations

import pytest

from arbiter.core.scan import DiagnosticScanner, ScanConfig, ScanError, full_scan, id_range
from arbiter.core.sources.base import Source
from ecustub import EcuStub, answer_main, three_ecu_bus


def scanner(source: Source, **cfg) -> DiagnosticScanner:
    source.open()
    return DiagnosticScanner(source, ScanConfig(rate=100000, timeout=0.01, **cfg)).arm()


# ---- deterministic discovery against the ECU stub -----------------------------------------
def test_discovers_ecus_and_response_ids():
    sc = scanner(three_ecu_bus())
    ecus = sc.discover_ecus(range(0x730, 0x7F0))
    assert sorted(r.request_id for r in ecus) == [0x737, 0x7DF, 0x7E0]
    pairs = {r.request_id: r.response_id for r in ecus}
    assert pairs[0x7E0] == 0x7E8 and pairs[0x737] == 0x73F


@pytest.mark.parametrize("seed", [1, 2, 3, 4, 5])
def test_no_false_positives_on_a_noisy_bus(seed):
    sc = scanner(three_ecu_bus(noise=True, seed=seed))
    ecus = sc.discover_ecus(range(0x700, 0x7F8))
    assert sorted(r.request_id for r in ecus) == [0x737, 0x7DF, 0x7E0]


def test_discovers_services_skipping_writes_by_default():
    sc = scanner(three_ecu_bus())
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    svcs = {s.service for s in sc.discover_services(main)}
    assert {0x10, 0x22, 0x3E} <= svcs
    assert 0x27 not in svcs and 0x2E not in svcs
    forced = {s.service for s in sc.discover_services(main, services=[0x27, 0x14, 0x85]) if s.supported}
    assert forced == {0x27, 0x14, 0x85}  # supported services return conditionsNotCorrect, not serviceNotSupported


def test_discovers_undocumented_dids():
    sc = scanner(three_ecu_bus())
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    dids = {d.did: d.text for d in sc.discover_dids(main, 0xF180, 0xF1FF)}
    assert dids[0xF190] == "1G1ZT53826F109149" and dids[0xF195] == "SW-2.4.1" and 0xF187 in dids
    body = next(r for r in sc.discover_ecus(range(0x737, 0x738)))
    body_dids = {d.did for d in sc.discover_dids(body, 0x0100, 0x0110)}
    assert 0x0102 in body_dids  # undocumented OEM identifier outside the standard range


def test_multiframe_did_reassembles():
    sc = scanner(three_ecu_bus())
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    vin = next(d for d in sc.discover_dids(main, 0xF190, 0xF190))
    assert vin.text == "1G1ZT53826F109149" and len(vin.value_hex) == 2 * 17  # 20-byte response spans several frames


def test_discovers_sessions():
    sc = scanner(three_ecu_bus())
    main = next(r for r in sc.discover_ecus(range(0x7E0, 0x7E1)))
    assert sc.discover_sessions(main) == [1, 2, 3, 4, 5, 6, 7]


def test_full_scan_report_shape():
    sc = scanner(three_ecu_bus())
    report = full_scan(sc, ids=range(0x730, 0x7F0), did_range=(0xF180, 0xF1A0))
    d = report.to_dict()
    assert len(d["responders"]) == 3
    assert any(s["service"] == "0x22" for s in d["services"]["0x7E0"])
    assert "0x7E0" in d["data_identifiers"]


def test_stop_halts_discovery():
    sc = scanner(three_ecu_bus())
    sc.stop()
    assert sc.discover_ecus(range(0x700, 0x7F8)) == []


# ---- guards ------------------------------------------------------------------------------
def test_scanner_guards():
    with pytest.raises(ScanError, match="not armed"):
        DiagnosticScanner(three_ecu_bus()).request(0x7E0, b"\x3e\x00")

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


def test_id_range_parsing():
    assert list(id_range("7E0-7E3")) == [0x7E0, 0x7E1, 0x7E2, 0x7E3]
    assert list(id_range("0x123")) == [0x123]
    with pytest.raises(ScanError):
        list(id_range("7FF-700"))


def test_extended_addressing_single_ecu():
    ecus = {0x18DA10F1: (0x18DAF110, answer_main)}
    sc = scanner(EcuStub(ecus), extended=True)
    found = sc.discover_ecus([0x18DA10F1, 0x18DA11F1])
    assert [r.request_id for r in found] == [0x18DA10F1] and found[0].extended


# ---- workspace guards and the live-capture pause path ------------------------------------
def test_did_range_width_and_disabled_guards():
    from arbiter.mcp.workspace import Workspace, WorkspaceError

    ws = Workspace(allow_scan=True)
    with pytest.raises(WorkspaceError, match="too wide"):
        ws.scan_diagnostics("sim:", did_start=0, did_end=0x5000)
    with pytest.raises(WorkspaceError, match="disabled"):
        Workspace().scan_diagnostics("sim:")


def test_scan_pauses_a_running_live_capture(tmp_path):
    import time

    from arbiter.mcp.workspace import Workspace

    ws = Workspace([str(tmp_path)], allow_scan=True)
    try:
        cid = ws.start_live("sim:?drive=0&diag=0")["capture_id"]
        time.sleep(0.3)
        report = ws.scan_diagnostics(cid, ids="730-7F0", did_start=0xF180, did_end=0xF1A0, rate=4000)
        assert [r["request_id"] for r in report["responders"]] == ["0x737", "0x7DF", "0x7E0"]
        assert ws.entry(cid).session.running
    finally:
        ws.shutdown()


# ---- one lenient end-to-end check against the real simulator source ----------------------
def test_scan_against_the_real_simulator():
    from arbiter.core.service import scan_diagnostics

    report = scan_diagnostics("sim:?drive=0&diag=0", ids="730-7F0", did_range=(0xF180, 0xF1A0), rate=2000)
    assert [r["request_id"] for r in report["responders"]] == ["0x737", "0x7DF", "0x7E0"]
    assert any(s["service"] == "0x22" for s in report["services"]["0x7E0"])
