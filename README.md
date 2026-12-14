<div align="center">

<img src="docs/icon.png" alt="Arbiter" width="112">

<h1 align="center">Arbiter</h1>

A CAN bus analyzer for vehicle security research, with a **Wireshark-style desktop app**, a **tshark-style CLI** and a deeply integrated **MCP server** for AI agents, all on one engine. It decodes **ISO-TP, UDS, OBD-II, J1939, CANopen, DBC** and **protocols you define yourself**. It turns the reverse-engineering workflow from *The Car Hacker's Handbook* into tools: a live **bus map**, **field inference** (counters, checksums, signals), **baseline vs action diffing**, **correlation** against known values, **passive fingerprinting**, an **expert/IDS** layer and guarded **replay** with **bisection**.

[![CI](https://github.com/keyuraghao/arbiter/actions/workflows/ci.yml/badge.svg)](https://github.com/keyuraghao/arbiter/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/keyuraghao/arbiter?include_prereleases)](https://github.com/keyuraghao/arbiter/releases)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.11%20%7C%203.12%20%7C%203.13-3776AB)
![Platforms](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-555)
[![License: MIT](https://img.shields.io/badge/license-MIT-f0a63a)](LICENSE)

<img src="docs/screenshots/main.png" alt="Arbiter: OBD-II and UDS traffic from the virtual vehicle, the VIN response selected with its reassembled bytes lit, the bus map and diagnostic transactions" width="100%">

</div>

## Why

A car's CAN bus carries thousands of frames a second, and almost none of them are documented. Wireshark can capture CAN through SocketCAN, but it treats the payload as opaque bytes. It doesn't reassemble ISO-TP, doesn't show which bytes are changing, and can't help you find the frame that unlocks the doors. The usual answer is a mix of can-utils in several terminals, a text editor for halving log files by hand, and a notebook for guesses.

Arbiter puts that workflow in one place and makes each step measurable:

- **Read the bus like Wireshark.** The engine reassembles and decodes the diagnostic protocols, and you filter with the same syntax.
- **See the bus like cansniffer.** It groups frames by ID, lights up changing bytes and counts bit flips.
- **Answer the questions you actually ask.** Which bytes are counters and checksums? Which bits changed when I pressed the button? Where does engine RPM live, and how is it scaled? Is something on this bus injecting frames? What car is this?
- **Confirm by replay.** Put frames back on a virtual or real bus with their original timing, and bisect a recording down to the frames that trigger an action.
- **Let an agent do the legwork.** Every capability is an MCP tool. An agent can capture, analyse, replay onto the virtual vehicle and annotate frames in your window while you watch.

It is built for research. The engine is passive by default, replay is armed per run, and an ICSim-style virtual vehicle ships with it, so everything can be learned and tested without touching a car.

## Features

**Capture from anything**
- Linux SocketCAN (`can0`, `vcan0`) with CAN FD, error frames and kernel timestamps.
- LAWICEL/SLCAN serial adapters on every OS, opened listen-only: CANtact, CANable, CANUSB, Arduino shields and reflashed ELM327 dongles.
- socketcand over TCP, to reach a Linux box's interfaces from Windows or macOS as Kayak does.
- Any python-can interface: PEAK, Kvaser, Vector, IXXAT, Intrepid, gs_usb.
- A seeded **virtual vehicle** with speed, RPM, doors, turn signals, coolant, checksummed messages, background noise and a diagnostic tester. It has ICSim's four difficulty levels and labelled injection, flood and fuzzy attack scenarios.

<img src="docs/screenshots/live.png" alt="Live capture with the bus map lighting changed bytes and the RPM and speed words plotted" width="100%">

**Decode like Wireshark, for CAN**
- CAN and CAN FD with error-frame classes.
- ISO-TP reassembly, including CAN FD and 32-bit lengths, extended addressing, and learning undocumented diagnostic pairs from the FF/FC/CF handshake.
- UDS with every ISO 14229 negative response code, KWP2000 service names, and OBD-II with PID formulas, DTC and VIN decoding.
- SAE J1939 and CANopen.
- DBC signals, with correct Intel and Motorola bit numbering, multiplexing and value tables.
- Display filters such as `uds.nrc && can.id == 0x7e8`, `obd.value > 3000`, `can.data[0] & 0xf0 == 0x10` and `can.id in {0x100..0x1ff}`, plus Decode As.

**Protocols nobody has written a dissector for**
- Define messages and bit fields in the **protocol builder**, with live validation and a preview on real frames. The fields become filterable (`body.locks == 0`), plottable and exportable.
- The analysis tools work on raw frames whatever the protocol. Inference, diff, correlation and the bus map need no dissector at all.

<img src="docs/screenshots/protocol-builder.png" alt="Protocol builder with live preview" width="100%">

**Active diagnostic discovery**
- Probe a bus to find ECUs and their undocumented UDS services, diagnostic sessions and data identifiers, the CaringCaribou workflow from Chapter 4, built in.
- The only transmitting tool in Arbiter, and guarded like replay: armed per scan, rate-capped, physical buses confirmed, state-changing services skipped unless you opt in. Works against the virtual vehicle with no hardware.

**Reverse engineering, automated**
- Field inference finds rolling counters, checksums (XOR, sum, CRC-8 SAE J1850 and AUTOSAR variants), flags, enums and 8/16-bit signals with endianness, and exports a DBC skeleton.
- Diff compares a quiet baseline with an action recording and ranks the bits that changed. That is the Chapter 5 door-unlock hunt without halving logs by hand.
- Correlation finds the bytes that track a known value, such as OBD PID 0x0C answers, and recovers the scale. On the virtual vehicle it reports `0x110 bytes 1-2, factor 0.25`, which is Chapter 7's `0xB89 / 4 = 738.25 rpm`.
- Passive fingerprinting in c0f's format identifies a vehicle without sending a frame.
- Replay bisection automates Figure 5-6's halving method.

<img src="docs/screenshots/correlate.png" alt="Correlation recovering the RPM signal and its scale" width="100%">

**Expert information and intrusion detection**
- Timing-based injection detection learns robust periods. It also flags new IDs, DLC changes, high-priority floods, error frames, NRCs, failed security access and brute-force patterns, session changes and ISO-TP errors, and exact bus load computed with real bit stuffing.
- Against labelled data (HCRL datasets or the simulator's attacks), it reports precision, recall and F1, with tunable thresholds.

<img src="docs/screenshots/expert.png" alt="Expert findings on an injection attack with injected frames shown in red" width="100%">

**Replay, safely**
- Original timing, a speed factor, in/out points, filtered or selected frames, and looping.
- An arm step, a rate cap, an instant stop and a second confirmation for physical buses.
- Replaying onto the virtual vehicle visibly moves its cluster.

<p><img src="docs/screenshots/replay.png" alt="Replay dialog" width="49%"> <img src="docs/screenshots/cluster.png" alt="Virtual vehicle cluster" width="38%"></p>

**Agents as first-class users**
- 48 MCP tools, 5 guided-investigation prompts and resources.
- Live capture sessions, a path sandbox, and replay only when allowed.
- The server attaches to a running window, so agents can apply filters, select frames and leave notes you see.

**Every parameter, live**
- One settings schema drives the settings window, `arbiter config` and the MCP tools.
- Changes apply immediately, including ones made from another process.

<img src="docs/screenshots/settings.png" alt="Settings window" width="70%">

## Interfaces

| Interface | Command | For |
|---|---|---|
| Desktop GUI | `arbiter-gui` | people doing the work interactively |
| CLI | `arbiter <command> ...` | scripting, quick triage, CI on capture files |
| MCP server | `arbiter mcp --allow DIR` | AI agents (Claude Code, Claude Desktop, Cursor, any MCP client) |

## Install

**Standalone (no Python needed).** Download the bundle for your OS from [Releases](https://github.com/keyuraghao/arbiter/releases), unpack it and run `arbiter-gui`. On Linux, `./install.sh` adds it to your menu and PATH without root.

**From source:**

```bash
uv venv && uv pip install -e ".[all]"        # GUI, MCP, serial adapters, python-can
arbiter-gui                                   # or: arbiter --help
```

## Quick start

```bash
arbiter simulate -o drive.pcapng --seconds 60          # traffic from the virtual vehicle
arbiter read drive.pcapng -Y "uds.nrc || obd.vin"      # tshark-style
arbiter infer drive.pcapng --id 1A0                     # counter + CRC-8 checksum
arbiter correlate drive.pcapng --obd-pid 0C             # where RPM lives and how it is scaled
arbiter expert drive.pcapng                             # findings and anomalies
sudo ip link add vcan0 type vcan && sudo ip link set up vcan0
arbiter sniff vcan0                                     # live grouped view
arbiter replay drive.pcapng vcan0 -Y "can.id == 0x19b"  # armed replay
```

Register the MCP server with Claude Code:

```bash
claude mcp add --scope user arbiter -- arbiter mcp --allow ~/captures
```

## Verified

| | |
|---|---|
| Tests | 229 unit, property-based, integration, MCP end-to-end and GUI tests, plus 7 stress tests |
| SocketCAN | 300,000 frames at 43k frames/s captured with zero loss and in order, on a real kernel vcan |
| Large captures | about 186 bytes of memory per frame; files open at about 150k frames/s and stream into the window; filtering 0.86M frames/s on base fields and about 0.6M frames/s on decoded fields |
| GUI | jumping anywhere in a 1M-row capture repaints in under 150 ms |
| Replay timing | p99 schedule error 0.05 ms |
| DBC decoding | cross-checked against cantools on thousands of random Intel and Motorola signals |
| Wireshark | pcapng exports are read correctly by tshark, including CAN FD, extended IDs and comments |

Linux results are measured locally. Windows and macOS are covered by CI only.

## Documentation

- [GUI guide](docs/gui.md)
- [CLI reference](docs/cli.md)
- [MCP server](docs/mcp.md)
- [Display filters](docs/filters.md)
- [Custom protocols](docs/protocols.md)
- [Analysis methods](docs/analysis.md)
- [Diagnostic discovery](docs/scan.md)
- [Capture sources and formats](docs/sources.md)
- [How the book maps to Arbiter](docs/research.md)

## License

MIT. See [LICENSE](LICENSE). Arbiter is an independent project and is not affiliated with Wireshark or No Starch Press.
