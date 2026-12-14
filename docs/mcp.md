# MCP server

Arbiter's MCP server exposes the whole engine to AI agents: everything the GUI and CLI can do is a tool, including live capture sessions, replay onto the virtual vehicle and a shared session with an open Arbiter window. Read-only analysis tools are always available; tools that change something are annotated as such; tools that put frames on a bus exist only when you allow them.

## Transports

| Transport | Command | Endpoint |
|---|---|---|
| stdio (default) | `arbiter mcp --allow ~/captures` | Claude Code, Claude Desktop, Cursor, Windsurf |
| Streamable HTTP | `arbiter mcp --transport streamable-http --port 8765 --allow ~/captures` | `http://127.0.0.1:8765/mcp` |
| SSE (legacy) | `arbiter mcp --transport sse --port 8765 --allow ~/captures` | `http://127.0.0.1:8765/sse` |

`arbiter-mcp` is the same server as a standalone script. Capture files listed after the options are opened at start: `arbiter mcp --allow ~/captures ~/captures/drive.pcapng`.

## Registering

| Agent | How |
|---|---|
| Claude Code | `claude mcp add --scope user arbiter -- arbiter mcp --allow ~/captures` |
| Claude Code over HTTP | `claude mcp add --transport http arbiter http://127.0.0.1:8765/mcp` |
| Claude Desktop, Cursor, others | add `{"mcpServers": {"arbiter": {"command": "arbiter", "args": ["mcp", "--allow", "/home/you/captures"]}}}` to the client's MCP config |
| Standalone bundle | use the full path to the bundle's `arbiter` executable; Help > MCP setup in the GUI prints the exact command for your installation |

## Permissions

- **Files.** The server reads and writes only inside the directories given with `--allow` (repeatable) or `ARBITER_ALLOWED_PATHS` (`:` separated, `;` on Windows). Paths are resolved, including symlinks and `..`, before the check. With neither, only the current directory is allowed.
- **Replay.** `replay_frames`, `replay_status`, `stop_replay`, `bisect_start` and `bisect_step` are registered only with `--allow-replay`, and then refuse physical buses unless `--allow-physical` is also given. A live capture of the virtual vehicle is a valid target, which makes the full record, replay and bisect loop safe for an agent to run on its own.
- **Network.** HTTP transports bind to 127.0.0.1 by default.

## Tools

| Group | Tools |
|---|---|
| Orientation | `arbiter_overview`, `list_sources`, `list_fields`, `validate_filter`, `get_settings`, `set_setting` |
| Captures | `open_capture`, `simulate_capture`, `simulation_answer_key`, `start_live_capture`, `live_status`, `stop_live_capture`, `close_capture`, `capture_summary`, `export_capture` |
| Frames | `list_frames`, `count_frames`, `frame_detail`, `decode_frames`, `field_series`, `raw_series` |
| Analysis | `id_statistics`, `bus_map`, `infer_fields`, `diff_captures`, `diff_time_windows`, `correlate`, `fingerprint`, `expert_info`, `diagnostic_transactions`, `decode_vin`, `decode_dtc` |
| Signals and protocols | `load_dbc`, `export_inferred_dbc`, `define_protocol` |
| Virtual vehicle | `simulator_state`, `simulator_control` |
| Replay (opt-in) | `replay_frames`, `replay_status`, `stop_replay`, `bisect_start`, `bisect_step` |
| Active discovery (opt-in) | `scan_diagnostics` (requires `--allow-scan`; transmits; refuses physical buses without `--allow-physical`) |
| Shared GUI session | `gui_status`, `gui_snapshot`, `gui_apply_filter`, `gui_select_frame`, `gui_annotate`, `gui_show` |

Expensive analyses are cached per capture until the capture or a setting changes, so an agent can re-ask cheaply. Every tool reports failures as readable messages (a bad filter says `use == to compare`, a path outside the sandbox names the allowed directories).

## Resources and prompts

Resources: `arbiter://captures`, `arbiter://capture/{capture_id}/summary`, `arbiter://settings`, `arbiter://fields`, `arbiter://guide/filters`.

Prompts (guided investigations): `find_action_signal` (which frame implements an action), `identify_rpm` (find and scale RPM and speed), `triage` (first look at a capture), `audit_diagnostics` (who accessed which ECU and how), `ids_evaluation` (tune the detector on labelled data).

## Working alongside a human

While an Arbiter window is open (and Settings > Agents > *Let MCP agents attach* is on), the server finds it automatically. The window listens on 127.0.0.1 and accepts only clients that present a token from a file only your user can read. An agent can then:

- `gui_snapshot` to analyse exactly what you are looking at (it becomes capture `gui`),
- `gui_apply_filter` and `gui_select_frame` to show you what it found,
- `gui_annotate` to leave notes on frames that appear in your packet list and Notes panel and are saved into pcapng.

Each tool call the agent makes is listed in the window's Agent panel as it happens.

## A typical session

```
arbiter_overview()
start_live_capture(source="sim:?seed=3&diag=0&drive=0")          -> live1
simulator_control(live1, "doors", 15)          # all locked
... wait 2 s ...
simulator_control(live1, "doors", 0)           # the action
diff_time_windows(live1, 0, 1.9, 2.0, 3.0)     -> 0x19B byte 2 bits 0-3 rank first
export_capture(live1, "doors.pcapng"); open_capture("doors.pcapng") -> cap2
simulator_control(live1, "doors", 15)
bisect_start(cap2, target=live1, stop_at=4)    # needs --allow-replay
  loop: simulator_state(live1) -> doors unlocked? -> bisect_step(session_id, reproduced)
  -> candidates include 0x19B
define_protocol({"name": "body", "messages": [{"id": "0x19B", "fields": [{"name": "locks", "start_bit": 16, "length": 4}]}]})
gui_annotate(<frame>, "door lock bitmask, bit0 driver .. bit3 rear right")
```

This exact scenario runs as `scripts/mcp_door_hunt.py` and as part of the test suite.
