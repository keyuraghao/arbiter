# Desktop GUI

Start it with `arbiter-gui` (or `arbiter gui`, or the `arbiter-gui` executable in the standalone bundle). Pass a capture file to open it, or `--sim` to start capturing from the virtual vehicle.

![Main window](screenshots/main.png)

## Layout

The window follows Wireshark's model so it feels familiar from the first minute.

- **Filter bar.** Type a display filter and press Enter. The border turns green when the filter is valid and red when it is not, with the reason in the tooltip. Field names complete as you type (`uds.` lists every UDS field). Recent filters are one click away. The pill on the right shows displayed / total frames.
- **Packet list.** Number, time, interface (with `TX` for frames sent from this machine), ID, protocol, DLC, data and a one-line summary. Rows are coloured by protocol; error frames and negative responses get a red tint; frames with notes get an amber tint; frames labelled as attacks in a dataset are red. The list is virtualized, so a million frames scroll as smoothly as a hundred. Click a column header to sort by it and click again to reverse; sorting by No. ascending restores capture order.
- **Protocol tree.** Every layer the engine recognised, with each field's filter name in its tooltip. Right-click a field to apply it as a filter, AND it with the current one, plot it or copy its value.
- **Bytes pane.** Hex and ASCII. Selecting a field in the tree lights its bytes. Multi-frame ISO-TP messages get a second tab with the reassembled payload, so a VIN or a long UDS response can be read in one place.

## Docks

Every dock can be closed, floated or rearranged, and reopened from the View menu.

- **Bus map.** One row per identifier, cansniffer style; click a header to sort (numerically) by count, period or number of changes. Bytes glow amber when they change and fade back (the fade time is a setting). Double-click a row to filter on that ID; right-click to infer its fields or plot a byte or a 16-bit word.
- **Plot.** Time series of any numeric field (`obd.value`, `dbc.EngineSpeed`, a custom protocol field) or of raw bytes. Hover for a readout. Statistics > Bus load graph adds the bus load over time.
- **Expert.** Findings as they happen: possible injection (timing), new identifiers, DLC changes, floods, error frames, negative responses, failed security access, session changes and ISO-TP errors. Double-click to jump to the frame. Analyze > Expert information (full rescan) recomputes everything and, for labelled captures, shows precision and recall in the status bar.
- **Diagnostics.** UDS and OBD-II requests paired with their responses, with latency and outcome.
- **Notes.** Notes you or an agent attached to frames. Notes are saved as packet comments when you save as pcapng, and Wireshark shows them too.
- **Agent.** Each MCP tool call an attached agent makes, as it happens, and the commands to register Arbiter with your agent.
- **Virtual vehicle.** The simulator's instrument cluster and ICSim-style controls (hold to accelerate, turn signals, door locks). It is active while you capture from the virtual vehicle.

![Live capture](screenshots/live.png)

## Capturing

Capture > Start capture (Ctrl+E) lists SocketCAN interfaces, USB serial adapters and the virtual vehicle; you can also type any source URI (see [sources](sources.md)). The optional capture filter keeps only matching IDs (`+7E0/7F0 -100`). The status bar shows the source, frames per second and bus load at the configured bit rate. When a capture holds more frames than the configured limit, the oldest are dropped and the status bar says how many.

## Replay

Replay > Replay (Ctrl+R) sends every frame, the displayed frames or the selected frames to a target, with the recorded timing times a speed factor, optionally looping, under a frame-rate cap. You must press **Arm replay** before **Start** becomes available, and arming lasts for one run. A physical bus also needs the confirmation checkbox. Esc or Stop halts at once.

Replay > Replay bisect finds the frames behind an action: capture on the target bus first (for practice, the virtual vehicle), then display the recording that contains the action. Arbiter replays half of it and asks whether the action happened, halving until a handful of frames remain.

![Replay](screenshots/replay.png)

## Analysis menus

- **Analyze > Infer fields** (Ctrl+I): counters, checksums, flags, enums and signals per ID.
- **Analyze > Diff baseline vs action**: pick a quiet capture and one recorded while doing the action.
- **Analyze > Correlate**: give an OBD-II PID in hex (0C for RPM) or a DBC signal name.
- **Analyze > Fingerprint vehicle**: the c0f-style fingerprint.
- **Analyze > Define protocol** (Ctrl+P): the protocol builder. See [protocols](protocols.md).
- **Analyze > Export inferred DBC**: a DBC skeleton from the inference results.
- **Statistics > Identifiers and bus load**: per-ID counts, rates, periods, jitter and exact bus load.

## Settings

Edit > Settings (Ctrl+,) shows every parameter, grouped and searchable. Every control applies immediately: the theme, font, time format, colouring and refresh rate update the window; dissection options re-dissect the open capture; analysis thresholds take effect on the next frame. Invalid values are shown inline and not applied. Changes made outside the window (with `arbiter config set` or by an agent) appear in the open window within a moment.

![Settings](screenshots/settings.png)

## Remembered between sessions

Window size and position, the arrangement of the docks, recent files (File > Open recent), the filter history and your saved filter buttons are kept in `ui-state.json` next to the settings. Saved filter buttons appear under the filter bar: type a filter, press **Save filter**, give it a label; right-click a button to remove it.

## Opening large files

Files load in the background: frames appear in the list while the rest of the file is read, the status bar says `loading...`, and Esc cancels. Files keep every frame; the frame limit in Settings applies to live captures only.

## Keyboard

| Key | Action |
|---|---|
| Ctrl+O | Open |
| Ctrl+S / Ctrl+Shift+S | Save (to the last Save as target) / Save as |
| Ctrl+E / Ctrl+. / Ctrl+Shift+R | Start / stop / restart capture |
| Ctrl+F | Focus the filter bar |
| Ctrl+G | Go to frame |
| Ctrl+M | Note on the selected frame |
| Ctrl+Down / Ctrl+Up | Next / previous frame with the same id |
| F3 / Shift+F3 | Next / previous note |
| Ctrl+Home / Ctrl+End | First / last frame |
| Ctrl+Shift+C / Ctrl+Alt+C | Copy selected frames as text / copy the protocol tree |
| Esc | Cancel a file load, stop a replay |
| Ctrl+R | Replay |
| Ctrl+I / Ctrl+P / Ctrl+D | Infer fields / Define protocol / Load DBC |
| Ctrl+Shift+T | Toggle light and dark theme |
| Ctrl++ / Ctrl+- | Larger / smaller text |
| F1 | Display filter reference |

Drop a capture file on the window to open it, a `.dbc` to load it, or a protocol `.json` to enable it.
