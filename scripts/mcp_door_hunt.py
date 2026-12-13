"""End-to-end agent scenario over stdio: find the door-lock frame on the live virtual vehicle by record, diff and replay bisection."""

from __future__ import annotations

import json
import sys
import tempfile
import time

import anyio
from mcp.client.client import Client
from mcp.client.stdio import StdioServerParameters


async def main() -> int:
    work = tempfile.mkdtemp(prefix="arbiter-mcp-")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "arbiter.mcp.server", "--allow", work, "--allow-replay"],
        env={"ARBITER_CONFIG_DIR": work},
    )
    async with Client(params) as c:

        async def call(name: str, **args):
            r = await c.call_tool(name, args)
            if r.is_error:
                raise RuntimeError(f"{name}: {r.content[0].text}")
            return (
                r.structured_content.get("result", r.structured_content)
                if r.structured_content
                else json.loads(r.content[0].text)
            )

        live = await call("start_live_capture", source="sim:?seed=3&level=1&diag=0&drive=0")
        cid = live["capture_id"]
        await call("simulator_control", capture_id=cid, control="doors", value=15)
        await anyio.sleep(2.0)
        await call("simulator_control", capture_id=cid, control="doors", value=0)  # the "action": unlock all doors
        await anyio.sleep(1.0)
        rec = await call("live_status", capture_id=cid)
        print(
            "recorded",
            rec["frames"],
            "frames at",
            rec["frames_per_second"],
            "fps, bus load",
            rec.get("busload_pct"),
            "%",
        )
        t_end = rec["duration_s"]
        diff = await call(
            "diff_time_windows",
            capture_id=cid,
            baseline_start=0,
            baseline_end=1.9,
            action_start=2.0,
            action_end=t_end,
            top=3,
        )
        print("diff top:", [(d["id"], d["kind"], d["bits"]) for d in diff])
        snap = await call("export_capture", capture_id=cid, path=f"{work}/doors.pcapng")
        rec_cap = (await call("open_capture", path=snap["path"]))["capture_id"]
        await call("simulator_control", capture_id=cid, control="doors", value=15)  # lock again before bisecting
        step = await call("bisect_start", capture_id=rec_cap, target=cid, stop_at=4, speed=0)
        rounds = 0
        while not step["done"]:
            await anyio.sleep(0.3)
            state = await call("simulator_state", capture_id=cid)
            unlocked = state["doors_locked_bits"] == 0
            if unlocked:
                await call("simulator_control", capture_id=cid, control="doors", value=15)
            step = await call("bisect_step", session_id=step["session_id"], reproduced=unlocked)
            rounds += 1
        print(f"bisect finished in {rounds} answers, frames {step['range']}, candidates {step['candidates']}")
        key = await call("simulation_answer_key", capture_id=cid)
        print("answer key doors:", key["doors"])
        tools = await c.list_tools()
        prompts = await c.list_prompts()
        res = await c.read_resource("arbiter://captures")
        print(len(tools.tools), "tools,", len(prompts.prompts), "prompts, resource bytes", len(res.contents[0].text))
        bad = await c.call_tool("open_capture", {"path": "/etc/passwd"})
        print("sandbox:", bad.is_error, bad.content[0].text[:110])
        await call("stop_live_capture", capture_id=cid)
        ok = any(c_["id"] == key["doors"]["id"] for c_ in step["candidates"]) and diff[0]["id"] == key["doors"]["id"]
        print("RESULT:", "PASS" if ok else "FAIL")
        return 0 if ok else 1


if __name__ == "__main__":
    t = time.time()
    rc = anyio.run(main)
    print(f"{time.time() - t:.1f}s")
    sys.exit(rc)
