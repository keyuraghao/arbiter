"""Arbiter MCP server: the whole engine exposed to AI agents.

Read-only analysis tools are always available. Replay tools appear only with --allow-replay, and physical buses additionally need --allow-physical. Files are read and written only inside the allowed directories.
"""

from __future__ import annotations

import argparse
import functools
import json
from collections.abc import Callable
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations

from .. import __version__
from .workspace import Workspace, WorkspaceError

INSTRUCTIONS = """Arbiter analyses CAN bus traffic (cars, trucks, industrial). Typical session:
1. arbiter_overview, then open_capture(path) / simulate_capture() / start_live_capture(source). Each returns a capture_id.
2. capture_summary and id_statistics to see the bus; expert_info for anomalies and diagnostic events; diagnostic_transactions for UDS/OBD request-response pairs.
3. list_frames with Wireshark-style display filters (validate_filter, list_fields help) and frame_detail for the protocol tree.
4. Reverse engineering: infer_fields (counters, checksums, flags, signals), diff_captures or diff_time_windows (what changed during an action), correlate (find bytes that track a known value such as OBD PID 0x0C), fingerprint (identify the vehicle passively).
5. Unknown protocols: define_protocol with a JSON spec; its fields become filterable as <name>.<field>. load_dbc decodes known signals as dbc.<Signal>.
6. If an Arbiter window is open, gui_* tools share the session with the human: apply filters, select frames, add notes they can see.
Frame numbers are 1-based. Times in results are seconds since the first frame. Hex ids are strings like "7E8"."""


def build(ws: Workspace) -> MCPServer:
    mcp = MCPServer("arbiter", title="Arbiter CAN analyzer", version=__version__, instructions=INSTRUCTIONS)
    ro = ToolAnnotations(read_only_hint=True, open_world_hint=False)
    rw = ToolAnnotations(read_only_hint=False, destructive_hint=False, open_world_hint=False)
    active = ToolAnnotations(read_only_hint=False, destructive_hint=True, open_world_hint=True)

    def tool(annotations: ToolAnnotations = ro) -> Callable:
        def deco(fn: Callable) -> Callable:
            @functools.wraps(fn)
            def wrapper(*args: Any, **kwargs: Any) -> Any:
                ws.log(fn.__name__, kwargs)
                try:
                    return fn(*args, **kwargs)
                except WorkspaceError as exc:
                    raise ToolError(str(exc)) from exc
                except (ValueError, KeyError) as exc:
                    raise ToolError(f"{type(exc).__name__}: {exc}") from exc

            return mcp.tool(annotations=annotations)(wrapper)

        return deco

    # ---- orientation -------------------------------------------------------------
    @tool()
    def arbiter_overview() -> dict:
        """Start here. Version, open captures, live sessions, running replays, whether a GUI window is attached, allowed directories and current settings."""
        return ws.overview()

    @tool()
    def list_sources() -> list[dict]:
        """CAN interfaces (SocketCAN), USB serial adapters (SLCAN) and the built-in virtual vehicle that can be passed to start_live_capture. Other URIs: socketcand:HOST:PORT/can0, pythoncan:INTERFACE:CHANNEL?bitrate=500000, file:PATH?speed=1."""
        return ws.sources()

    @tool()
    def list_fields(prefix: str = "") -> list[dict]:
        """Display filter fields with types, optionally only those starting with prefix (e.g. "uds.", "obd.", "isotp.", "j1939.", "dbc.", or a custom protocol name)."""
        return ws.fields(prefix)

    @tool()
    def validate_filter(display_filter: str) -> dict:
        """Check a Wireshark-style display filter. Syntax: can.id == 0x7e8 && uds.nrc, obd.pid == 0x0c and obd.value > 3000, can.data[0] & 0xf0 == 0x10, can.data[1:3] == 0b:89, can.id in {0x100..0x1ff 0x7df}, uds.service contains "Security", !isotp."""
        return ws.validate_filter(display_filter)

    # ---- captures ----------------------------------------------------------------
    @tool(rw)
    def open_capture(path: str) -> dict:
        """Open a capture file (pcap/pcapng with SocketCAN link type, candump log, Vector ASC, CSV including SavvyCAN and HCRL datasets, BLF/TRC with python-can). Returns capture_id and a summary."""
        return ws.open_capture(path)

    @tool(rw)
    def simulate_capture(seconds: float = 30.0, seed: int = 1, level: int = 1, attack: str = "none") -> dict:
        """Generate traffic from the built-in virtual vehicle (no hardware). level 0-3 raises reverse-engineering difficulty; attack is none, injection, dos or fuzzy (frames labelled R/T so expert_info reports detection precision and recall)."""
        return ws.simulate(seconds, seed, level, attack)

    @tool()
    def simulation_answer_key(capture_id: str) -> dict:
        """Ground truth for a simulated capture: where speed, RPM, doors, turn signals and checksums really are. Use only to check your own findings."""
        return ws.answer_key(capture_id)

    @tool(rw)
    def start_live_capture(source: str, capture_filter: str = "", max_seconds: float | None = None) -> dict:
        """Start capturing in the background from a source URI (see list_sources). capture_filter uses hex id/mask terms like "+7E0/7F0 -100". Poll with live_status; analysis tools work on the growing capture at any time."""
        return ws.start_live(source, capture_filter, max_seconds)

    @tool()
    def live_status(capture_id: str) -> dict:
        """Frames so far, frames per second, bus load and any source error for a live capture."""
        return ws.live_status(capture_id)

    @tool(rw)
    def stop_live_capture(capture_id: str) -> dict:
        """Stop a live capture. The frames stay available for analysis."""
        return ws.stop_live(capture_id)

    @tool(rw)
    def close_capture(capture_id: str) -> dict:
        """Forget a capture and free its memory."""
        return ws.close(capture_id)

    @tool()
    def capture_summary(capture_id: str) -> dict:
        """Frame count, duration, id count, protocol mix, learned ISO-TP pairs and the current display filter."""
        return ws.summary(capture_id)

    @tool()
    def list_frames(capture_id: str, display_filter: str = "", offset: int = 0, limit: int = 50) -> dict:
        """Frames as rows (number, time, id, data, protocol, info), optionally filtered. Page with offset/limit (max 500)."""
        return ws.list_frames(capture_id, display_filter, offset, limit)

    @tool()
    def count_frames(capture_id: str, display_filter: str) -> dict:
        """How many frames match a display filter."""
        return ws.count(capture_id, display_filter)

    @tool()
    def frame_detail(capture_id: str, frame_number: int) -> dict:
        """Full protocol tree of one frame (CAN, ISO-TP, UDS/OBD-II, J1939, CANopen, DBC, custom protocols) with byte offsets, plus the reassembled ISO-TP payload."""
        return ws.frame_detail(capture_id, frame_number)

    @tool()
    def decode_frames(frames: list[str]) -> list[dict]:
        """Dissect frames you type, in order, without a capture: ["7DF#0209020000000000", "7E8#1014490201314731", ...]. Multi-frame ISO-TP reassembles."""
        return ws.decode(frames)

    # ---- analysis ----------------------------------------------------------------
    @tool()
    def id_statistics(capture_id: str, display_filter: str = "", sort: str = "count", limit: int = 100) -> dict:
        """Per-id count, share, rate, period, jitter, DLCs, byte change counts and exact bus load (with real bit stuffing). sort: count, id, period, changes."""
        return ws.id_statistics(capture_id, display_filter, sort, limit)

    @tool()
    def bus_map(capture_id: str, ids: list[str] | None = None, display_filter: str = "") -> list[dict]:
        """cansniffer-style view per id: last data, how often each byte changed, per-bit flip counts ("byte.bit": n), byte value ranges. Use to spot which bits move."""
        return ws.bus_map(capture_id, ids, display_filter)

    @tool()
    def infer_fields(capture_id: str, can_id: str | None = None, include_constants: bool = False) -> list[dict]:
        """Classify every byte/bit of each id: rolling counters, checksums (XOR, sum, CRC-8 J1850/AUTOSAR variants), flags, enums, 8/16-bit signals with endianness."""
        return ws.infer(capture_id, can_id, include_constants)

    @tool()
    def diff_captures(baseline_capture_id: str, action_capture_id: str, top: int = 20) -> list[dict]:
        """Which ids and bits changed during an action. Baseline: no action. Action: performing it (unlock doors, press a button). Highest score first."""
        return ws.diff(baseline_capture_id, action_capture_id, top)

    @tool()
    def diff_time_windows(
        capture_id: str,
        baseline_start: float,
        baseline_end: float,
        action_start: float,
        action_end: float,
        top: int = 20,
    ) -> list[dict]:
        """Like diff_captures but on two time windows of one capture (seconds since the first frame)."""
        return ws.diff_windows(capture_id, baseline_start, baseline_end, action_start, action_end, top)

    @tool()
    def correlate(
        capture_id: str,
        obd_pid: int | None = None,
        signal: str | None = None,
        series: list[list[float]] | None = None,
        top: int = 10,
    ) -> dict:
        """Find the bytes that carry a known quantity and their scale: reference is OBD-II mode 01 answers for obd_pid (e.g. 12 for RPM), a DBC signal name, or series [[seconds_since_first_frame, value], ...]."""
        return ws.correlate(capture_id, obd_pid, signal, series, top)

    @tool()
    def fingerprint(capture_id: str, match_db: str | None = None) -> dict:
        """Passive vehicle fingerprint (c0f style): dynamic DLC, padding byte, common ids, main id and interval; optionally ranked matches from a fingerprint database file."""
        return ws.fingerprint(capture_id, match_db)

    @tool()
    def expert_info(capture_id: str, min_severity: str = "note", limit: int = 100) -> dict:
        """Expert findings: injection timing, new ids, DLC changes, floods, error frames, NRCs, failed security access, session changes, ISO-TP errors, bus load. Includes precision/recall when the capture carries attack labels."""
        return ws.expert(capture_id, min_severity, limit)

    @tool()
    def diagnostic_transactions(capture_id: str, limit: int = 100) -> list[dict]:
        """UDS and OBD-II requests paired with their responses: service, latency, outcome (positive, negative:<NRC>, pending, no response)."""
        return ws.transactions(capture_id, limit)

    @tool()
    def field_series(capture_id: str, field: str, display_filter: str = "", max_points: int = 2000) -> dict:
        """Time series of any numeric field: dbc.<Signal>, obd.value, j1939.spn, uds.sa.level, custom protocol fields."""
        return ws.series(capture_id, field, display_filter, max_points)

    @tool()
    def raw_series(
        capture_id: str, can_id: str, byte: int, bits: int = 8, big_endian: bool = True, max_points: int = 2000
    ) -> dict:
        """Time series of a raw byte window of one id (8, 16 or 32 bits), to check a hypothesis about where a signal lives."""
        return ws.raw_series(capture_id, can_id, byte, bits, big_endian, max_points)

    @tool()
    def decode_vin(vin: str) -> dict:
        """Decode a VIN: manufacturer (WMI), region, model year, check digit."""
        from ..core import service

        return service.decode_vin_text(vin)

    @tool()
    def decode_dtc(code: str) -> dict:
        """Decode a DTC given as 'P0068' or raw bytes '0068'."""
        from ..core import service

        try:
            return service.decode_dtc_text(code)
        except (ValueError, IndexError) as exc:
            raise WorkspaceError(f"{code!r} is not a DTC") from exc

    # ---- signals, protocols, export -------------------------------------------------
    @tool(rw)
    def load_dbc(path: str) -> dict:
        """Load a DBC so every matching frame decodes signals as dbc.<Signal> fields (filterable and plottable). Persists in settings."""
        return ws.load_dbc(path)

    @tool(rw)
    def export_inferred_dbc(capture_id: str, path: str, can_id: str | None = None) -> dict:
        """Write the inferred counters, checksums, flags and signals as a DBC skeleton to refine."""
        return ws.export_inferred_dbc(capture_id, path, can_id)

    @tool(rw)
    def define_protocol(spec: dict, save_path: str | None = None) -> dict:
        """Teach Arbiter a protocol it does not know. spec = {"name": "acme", "title": "ACME bus", "messages": [{"name": "Door", "id": "0x19B", "mask": "0x7FF", "summary": "locked={locked}", "fields": [{"name": "locked", "start_bit": 16, "length": 4}, {"name": "speed", "start_byte": 3, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h", "values": {"0": "off"}}]}]}. Fields become filterable as acme.locked. With save_path the definition is written and enabled permanently."""
        return ws.define_protocol(spec, save_path)

    @tool(rw)
    def export_capture(capture_id: str, path: str, display_filter: str = "") -> dict:
        """Save frames (optionally only filtered ones). Format by extension: .pcapng/.pcap (opens in Wireshark), .log (candump), .asc, .csv."""
        return ws.export(capture_id, path, display_filter)

    @tool()
    def get_settings() -> list[dict]:
        """Every setting with value, type, range and description (bit rate, ISO-TP ids, J1939/CANopen decoding, expert thresholds, display options)."""
        return ws.get_settings()

    @tool(rw)
    def set_setting(key: str, value: Any) -> dict:
        """Change a setting; it applies immediately to open captures and to the GUI. Dissection settings re-dissect open captures."""
        return ws.set_setting(key, value)

    # ---- simulator --------------------------------------------------------------------
    @tool()
    def simulator_state(capture_id: str) -> dict:
        """State of the virtual vehicle behind a live 'sim:' capture: speed, RPM, coolant, door locks, turn signals. Use it to verify the effect of a replay."""
        return ws.simulator_state(capture_id)

    @tool(rw)
    def simulator_control(capture_id: str, control: str, value: Any = True) -> dict:
        """Drive the virtual vehicle like ICSim's control panel: accelerate (true/false), auto (scripted drive), doors (lock bitmask 0-15), turn_left, turn_right."""
        return ws.simulator_control(capture_id, control, value)

    if ws.allow_scan:

        @tool(active)
        def scan_diagnostics(
            source: str,
            ids: str | None = None,
            did_start: int = 0xF180,
            did_end: int = 0xF1FF,
            extended: bool = False,
            include_write_services: bool = False,
            rate: float = 80.0,
        ) -> dict:
            """Actively discover ECUs and their undocumented UDS services, sessions and data identifiers on a bus (CaringCaribou-style). This TRANSMITS. `source` is a URI (sim:, can0, slcan:...). ids is a hex range like "7E0-7EF" (default 0x700-0x7F7, or 0x18DAxxF1 with extended). State-changing services (SecurityAccess, routines, writes, reset) are probed only with include_write_services=true. Physical buses are refused unless the server allows them. Try source "sim:" first."""
            return ws.scan_diagnostics(source, ids, did_start, did_end, extended, include_write_services, rate)

    if ws.allow_replay:

        @tool(active)
        def replay_frames(
            capture_id: str,
            target: str,
            display_filter: str = "",
            start_frame: int | None = None,
            end_frame: int | None = None,
            speed: float = 1.0,
            loop: bool = False,
            max_rate: float = 2000.0,
        ) -> dict:
            """Replay recorded frames onto a bus with their original timing (speed multiplier, optional in/out frame numbers and filter). target is a URI (vcan0, sim:) or the capture_id of a running live capture that can transmit, such as a live 'sim:' capture. Physical buses are refused unless the server allows them."""
            return ws.replay(capture_id, target, display_filter, start_frame, end_frame, speed, loop, max_rate)

        @tool()
        def replay_status(replay_id: str) -> dict:
            """Progress of a replay: sent, total, loops, running, error."""
            return ws.replay_status(replay_id)

        @tool(rw)
        def stop_replay(replay_id: str) -> dict:
            """Stop a replay immediately."""
            return ws.stop_replay(replay_id)

        @tool(active)
        def bisect_start(capture_id: str, target: str, stop_at: int = 8, speed: float = 1.0) -> dict:
            """Find the frames that trigger an action by replaying halves of a recording (Car Hacker's Handbook Figure 5-6). Replays the first half now; check the effect (simulator_state for a live sim target) and answer with bisect_step."""
            return ws.bisect_start(capture_id, target, stop_at, speed)

        @tool(active)
        def bisect_step(session_id: str, reproduced: bool) -> dict:
            """Say whether the last replayed half reproduced the action; replays the next half or reports the remaining candidate ids."""
            return ws.bisect_step(session_id, reproduced)

    # ---- shared session with the GUI ----------------------------------------------------
    @tool()
    def gui_status() -> dict:
        """Whether an Arbiter window is running and attached, with its capture name, frame count, display filter and selected frame."""
        return ws.gui_status()

    @tool(rw)
    def gui_snapshot() -> dict:
        """Copy the window's current capture into the workspace as capture_id 'gui' so every analysis tool can run on what the human sees."""
        ws.entries.pop("gui", None)
        return ws.summary(ws.gui_snapshot_entry().id)

    @tool(rw)
    def gui_apply_filter(display_filter: str) -> dict:
        """Apply a display filter in the human's window."""
        ws._check_filter(display_filter)
        return ws.gui_call("apply_filter", text=display_filter)

    @tool(rw)
    def gui_select_frame(frame_number: int) -> dict:
        """Select and scroll to a frame in the window, opening its protocol tree."""
        return ws.gui_call("select_frame", number=frame_number)

    @tool(rw)
    def gui_annotate(frame_number: int, note: str) -> dict:
        """Attach a note to a frame; the human sees it in the packet list and the Notes panel. Use it to explain findings."""
        return ws.gui_call("annotate", number=frame_number, note=note)

    @tool(rw)
    def gui_show(panel: str) -> dict:
        """Bring a panel to the front: busmap, plot, expert, transactions, notes, agent, simulator."""
        return ws.gui_call("show", panel=panel)

    # ---- resources ------------------------------------------------------------------------
    @mcp.resource(
        "arbiter://captures",
        name="captures",
        description="Open captures and their summaries",
        mime_type="application/json",
    )
    def res_captures() -> str:
        return json.dumps([ws.summary(c) for c in ws.entries], indent=2)

    @mcp.resource("arbiter://settings", name="settings", description="Current settings", mime_type="application/json")
    def res_settings() -> str:
        return json.dumps(ws.get_settings(), indent=2)

    @mcp.resource(
        "arbiter://fields", name="fields", description="All display filter fields", mime_type="application/json"
    )
    def res_fields() -> str:
        return json.dumps(ws.fields(), indent=2)

    @mcp.resource(
        "arbiter://capture/{capture_id}/summary",
        name="capture-summary",
        description="Summary of one capture",
        mime_type="application/json",
    )
    def res_capture(capture_id: str) -> str:
        try:
            return json.dumps(ws.summary(capture_id), indent=2)
        except WorkspaceError as exc:
            return json.dumps({"error": str(exc)})

    @mcp.resource(
        "arbiter://guide/filters", name="filter-guide", description="Display filter syntax", mime_type="text/markdown"
    )
    def res_guide() -> str:
        from ..core import filter as f

        return f.__doc__ or ""

    # ---- prompts: guided investigations -------------------------------------------------------
    @mcp.prompt(title="Find the frame behind a physical action")
    def find_action_signal(action: str = "unlocking the doors", capture_id: str = "") -> str:
        return (
            f"Goal: find which CAN id and bits implement '{action}'.\n"
            f"1. Use capture {capture_id or '<open or capture one>'}. If you have separate baseline and action recordings use diff_captures; "
            "otherwise use diff_time_windows around the moment of the action.\n2. For the top candidates call bus_map with those ids and infer_fields to see whether the changing bits are flags or values.\n"
            "3. Confirm with list_frames filtered on the id (e.g. can.id == 0x19b) to watch the bits change at the action time.\n"
            "4. If replay is allowed and a live simulator is running, use bisect_start/bisect_step or replay_frames on the single frame and check simulator_state.\n"
            "5. Report the id, byte, bit mask and meaning; define_protocol to make it filterable; gui_annotate the frame if a window is attached."
        )

    @mcp.prompt(title="Identify engine RPM and vehicle speed")
    def identify_rpm(capture_id: str = "") -> str:
        return (
            f"In capture {capture_id or '<id>'}: 1. count_frames with 'obd.pid == 0x0c && obd.reply' and 'obd.pid == 0x0d && obd.reply'. "
            "2. If there are at least 4 answers, correlate with obd_pid=12 (RPM) and obd_pid=13 (speed); take the top candidate and its suggested_factor. "
            "3. Otherwise run infer_fields and look for smooth 16-bit signals; check them with raw_series. "
            "4. Write the result as a DBC with export_inferred_dbc or define_protocol, and explain the scaling (Chapter 7's 0xB89 / 4 = 738.25 rpm style)."
        )

    @mcp.prompt(title="Triage a capture")
    def triage(path: str = "") -> str:
        return (
            f"Open {path or 'the capture'} with open_capture. Then: capture_summary; id_statistics sorted by count; expert_info at warn; diagnostic_transactions; "
            "fingerprint. Summarise: what bus this is (passenger car OBD, J1939 truck, CANopen), bus load, diagnostic activity (sessions, security access, writes), "
            "anomalies that look like injection or flooding, and the five ids most worth reverse engineering (infer_fields on them)."
        )

    @mcp.prompt(title="Audit diagnostic activity")
    def audit_diagnostics(capture_id: str = "") -> str:
        return (
            f"In capture {capture_id or '<id>'}: diagnostic_transactions; list_frames with 'uds.sid == 0x27' to inspect SecurityAccess seeds and keys "
            "(check for repeated or low-entropy seeds and failed keys); 'uds.session' for session changes; 'uds.sid in {0x2e 0x3d 0x34 0x36 0x31}' for writes, downloads and routines. "
            "Report which ECUs (id pairs) were accessed, what was read or written, and any brute force pattern."
        )

    @mcp.prompt(title="Evaluate the intrusion detector")
    def ids_evaluation(capture_id: str = "") -> str:
        return (
            f"For labelled capture {capture_id or '<id>'} (or simulate_capture with attack=injection, dos, fuzzy): run expert_info and read ids_evaluation. "
            "Then sweep set_setting('analysis.injection_ratio', ...) over 0.3-0.7 and 'analysis.expert_learn_seconds', rerun, and report the precision/recall trade-off as a table."
        )

    return mcp


def run(
    transport: str = "stdio",
    host: str = "127.0.0.1",
    port: int = 8765,
    allow: list[str] | None = None,
    allow_replay: bool = False,
    allow_physical: bool = False,
    allow_scan: bool = False,
    preopen: list[str] | None = None,
) -> None:
    ws = Workspace(allow, allow_replay, allow_physical, allow_scan)
    for p in preopen or []:
        try:
            ws.open_capture(p)
        except WorkspaceError as exc:
            import sys

            print(f"arbiter mcp: {exc}", file=sys.stderr)
    server = build(ws)
    try:
        if transport == "stdio":
            server.run("stdio")
        elif transport in ("streamable-http", "sse"):
            server.run(transport, host=host, port=port)  # type: ignore[call-overload]
        else:
            raise SystemExit(f"unknown transport {transport!r}")
    finally:
        ws.shutdown()


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="arbiter-mcp", description="Arbiter MCP server")
    ap.add_argument("captures", nargs="*")
    ap.add_argument("--transport", default="stdio", choices=["stdio", "streamable-http", "sse"])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--allow", action="append", default=[])
    ap.add_argument("--allow-replay", action="store_true")
    ap.add_argument("--allow-scan", action="store_true", help="expose the active diagnostic discovery tool")
    ap.add_argument("--allow-physical", action="store_true")
    a = ap.parse_args(argv)
    run(a.transport, a.host, a.port, a.allow, a.allow_replay, a.allow_physical, a.allow_scan, a.captures)


if __name__ == "__main__":
    main()
