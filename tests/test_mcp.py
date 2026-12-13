from __future__ import annotations

import json
import sys

import anyio
import pytest

pytest.importorskip("mcp")
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters

from arbiter.bridge import BridgeClient, BridgeServer
from arbiter.mcp.server import build
from arbiter.mcp.workspace import Workspace, WorkspaceError


def _result(r):
    assert not r.is_error, r.content[0].text
    sc = r.structured_content
    return sc.get("result", sc) if sc is not None else json.loads(r.content[0].text)


def test_stdio_end_to_end(tmp_path):
    """Spawn the real server over stdio and drive a full analysis session with the official client."""

    async def main():
        params = StdioServerParameters(
            command=sys.executable,
            args=["-m", "arbiter.mcp.server", "--allow", str(tmp_path)],
            env={"ARBITER_CONFIG_DIR": str(tmp_path / "cfg")},
        )
        async with Client(params) as c:
            names = {t.name for t in (await c.list_tools()).tools}
            assert {
                "open_capture",
                "list_frames",
                "frame_detail",
                "infer_fields",
                "correlate",
                "define_protocol",
                "gui_annotate",
            } <= names
            assert "replay_frames" not in names  # replay tools only with --allow-replay
            cap = _result(await c.call_tool("simulate_capture", {"seconds": 20, "seed": 2}))
            cid = cap["capture_id"]
            rows = _result(
                await c.call_tool("list_frames", {"capture_id": cid, "display_filter": "obd.vin", "limit": 5})
            )
            assert rows["total_matching"] >= 1
            n = rows["frames"][0]["no"]
            detail = _result(await c.call_tool("frame_detail", {"capture_id": cid, "frame_number": n}))
            assert "1G1ZT53826F109149" in json.dumps(detail)
            bad = await c.call_tool("list_frames", {"capture_id": cid, "display_filter": "can.id = 1"})
            assert bad.is_error and "use ==" in bad.content[0].text
            bad = await c.call_tool("open_capture", {"path": "/etc/passwd"})
            assert bad.is_error and "outside the allowed" in bad.content[0].text
            out = _result(
                await c.call_tool(
                    "export_capture", {"capture_id": cid, "path": str(tmp_path / "x.pcapng"), "display_filter": "uds"}
                )
            )
            assert out["frames"] > 0
            opened = _result(await c.call_tool("open_capture", {"path": str(tmp_path / "x.pcapng")}))
            assert opened["frames"] == out["frames"]
            proto = _result(
                await c.call_tool(
                    "define_protocol",
                    {
                        "spec": {
                            "name": "acme",
                            "messages": [{"id": "0x19B", "fields": [{"name": "locks", "start_bit": 16, "length": 4}]}],
                        }
                    },
                )
            )
            assert proto["fields"] == ["acme.locks"]
            assert (
                _result(await c.call_tool("count_frames", {"capture_id": cid, "display_filter": "acme.locks"}))[
                    "matching"
                ]
                > 0
            )
            s = _result(await c.call_tool("set_setting", {"key": "dissect.canopen", "value": True}))
            assert s["value"] is True
            corr = _result(await c.call_tool("correlate", {"capture_id": cid, "obd_pid": 12}))
            assert corr["candidates"][0]["id"] == "0x110"
            prompts = await c.list_prompts()
            assert {p.name for p in prompts.prompts} >= {"find_action_signal", "triage"}
            res = await c.read_resource("arbiter://captures")
            assert cid in res.contents[0].text
            gui = _result(await c.call_tool("gui_status", {}))
            assert gui["attached"] is False

    anyio.run(main)


def test_replay_tools_and_physical_guard(tmp_path):
    ws = Workspace([str(tmp_path)], allow_replay=True)
    try:
        live = ws.start_live("sim:?diag=0&drive=0")
        rec = ws.simulate(5, seed=1)
        with pytest.raises(WorkspaceError, match="virtual buses"):
            ws.replay(rec["capture_id"], "slcan:/dev/ttyUSB9?mode=normal")
        r = ws.replay(rec["capture_id"], live["capture_id"], display_filter="can.id == 0x19b", speed=0)
        import time

        time.sleep(0.5)
        assert ws.replay_status(r["replay_id"])["sent"] > 0
    finally:
        ws.shutdown()
    ws2 = Workspace([str(tmp_path)])
    with pytest.raises(WorkspaceError, match="disabled"):
        ws2.replay("x", "sim:")


def test_workspace_path_sandbox(tmp_path):
    ws = Workspace([str(tmp_path / "ok")])
    (tmp_path / "ok").mkdir()
    (tmp_path / "secret.txt").write_text("x")
    link = tmp_path / "ok" / "link.log"
    link.symlink_to(tmp_path / "secret.txt")
    for bad in (str(tmp_path / "secret.txt"), str(tmp_path / "ok" / ".." / "secret.txt"), str(link), "", "a\x00b"):
        with pytest.raises(WorkspaceError):
            ws.path(bad)
    assert ws.path("new.pcapng", must_exist=False).parent == (tmp_path / "ok").resolve()


def test_gui_bridge_roundtrip_and_token(tmp_path):
    calls = []

    def handler(cmd, args):
        calls.append((cmd, args))
        if cmd == "status":
            return {"name": "demo", "frames": 3}
        if cmd == "snapshot":
            return {"name": "demo", "lines": ["(1.0) can0 7DF#02010D", "(1.1) can0 7E8#03410D00"]}
        if cmd == "annotate":
            return {"annotated": args["number"]}
        raise ValueError("unknown")

    srv = BridgeServer(handler)
    srv.start()
    try:
        ws = Workspace([str(tmp_path)])
        assert ws.gui_status()["attached"] is True
        snap = ws.gui_snapshot_entry()
        assert snap.store.count == 2 and snap.store.protocols == ["OBD-II", "OBD-II"]
        assert ws.gui_call("annotate", number=2, note="speed reply") == {"annotated": 2}
        with pytest.raises(WorkspaceError):
            ws.gui_call("nonsense")
        import socket

        s = socket.create_connection(("127.0.0.1", srv.port))
        f = s.makefile("rwb")
        f.write(b'{"token": "wrong"}\n')
        f.flush()
        assert b"bad token" in f.readline()
        s.close()
        assert ("annotate", {"number": 2, "note": "speed reply"}) in calls
    finally:
        srv.stop()
    assert not BridgeClient().connect()


def test_server_builds_with_all_features(tmp_path):
    ws = Workspace([str(tmp_path)], allow_replay=True)
    m = build(ws)

    async def count():
        return len(await m.list_tools())

    assert anyio.run(count) >= 48
