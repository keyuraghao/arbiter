# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-13

### Added
- Click a packet list header to sort by that column, and click it again to reverse the order. The selected frame stays selected, go-to-frame still finds it, and live frames land in sorted position (newest on top when No. is descending, with autoscroll following the top).
- The Expert and Diagnostics panels sort on a header click too, with frame numbers, counts and latencies compared as numbers and severities ordered by rank.

### Fixed
- The Windows `.exe` and the macOS app showed PyInstaller's generic icon instead of Arbiter's, because the icon files the build expected were never committed. They are now in `packaging/` (regenerate with `scripts/make_icons.py`), and a missing icon fails the build instead of silently falling back.
- Linux install now puts the icon in every standard size, refreshes the icon and desktop caches, and matches the window's class (`Arbiter`), so the menu, dock and window switcher show the Arbiter icon.
- Result tables (inference, correlation and other analysis dialogs) sort a column that mixes numbers and blanks numerically instead of erratically.
- The macOS download now contains `Arbiter.app` (with its icon and the CLI inside it) instead of a bare folder of executables, and the app reports the real version.
- Release builds check that the Windows executables embed the Arbiter icon and that the macOS app carries it, and a manual release run builds without publishing.
- On Windows, a setting changed in the app could snap back to its old value. A save that Windows refused while something held the file open left the old file behind, and the window then reloaded it. Saves now retry a briefly locked file, and a reload applies only keys another process actually changed.
- GUI tests wait for queued events instead of sleeping a fixed time, which made them fail on slow Windows runners.

## [0.3.0] - 2026-12-13

### Added
- Active diagnostic discovery (CaringCaribou-style), the first transmitting tool in Arbiter: find ECUs on a bus, then for each one the UDS services it supports, the diagnostic sessions it enters and the data identifiers it reads out, including undocumented ones. Available as `arbiter scan`, as the GUI Analyze menu's "Discover ECUs and UDS services", and as the MCP tool `scan_diagnostics`.
- Guards on discovery matching replay: armed per scan, rate-capped, stoppable; physical buses refused without explicit confirmation; state-changing services (SecurityAccess, routines, writes, reset) skipped unless opted in; the MCP tool is registered only with `--allow-scan`.
- The virtual vehicle now answers like a real ECU, with a defined supported-service and data-identifier set per ECU, so discovery can be learned and tested without hardware.

### Security
- Diagnostic discovery transmits; see docs/scan.md and SECURITY.md. It never probes state-changing services or scans a physical bus by default.

## [0.2.1] - 2026-12-13

### Fixed
- On Windows, a settings change made by the CLI or an agent could reset the open window's settings to their defaults, because the change was noticed while the file was still being replaced. The window now applies only keys from a file that parsed and retries on a read failure.
- When a background file load finished, its last batch of frames appeared only on the next refresh; it now appears immediately.

## [0.2.0] - 2026-12-13

### Added
- Large captures open in the background: frames stream into the window while the file loads, the UI stays responsive, and Esc cancels.
- Window layout, dock arrangement, recent files (File > Open recent), filter history and saved filter buttons are remembered between sessions.
- Saved filter buttons: Save filter turns the current display filter into a one-click button under the filter bar; right-click removes it.
- Save (Ctrl+S) writes to the file last saved with Save as; Save as moved to Ctrl+Shift+S. Arbiter asks before discarding an unsaved live capture (Settings > Display can turn this off).
- Navigation: next/previous frame with the same id (Ctrl+Down/Up), next/previous note (F3/Shift+F3), first/last frame (Ctrl+Home/End).
- Copy selected frames as text or as a candump log, and copy the protocol tree (Edit menu and context menu).
- The bus map sorts by any column, numerically.
- A crash dialog with details (also written to crash.log) instead of the window disappearing on an unexpected error.
- `arbiter read -e can.id,obd.value` prints fields as CSV, like `tshark -T fields`, with `--sep` for the separator.
- Shell completion for the CLI (`arbiter --install-completion`).
- `arbiter-gui --version`.
- `scripts/bench.py`, a repeatable performance baseline.

### Changed
- Memory per frame cut from about 421 to 186 bytes: frame metadata is allocated only when a frame carries a note, the Info text of plain frames is derived on demand, and per-id periods live in a compact float array.
- Opening files is about 40% faster; filtering on decoded fields is up to 15 times faster because only frames whose protocol can carry the filtered fields are dissected.
- Agent (MCP) analyses are cached per capture state and settings, so repeated calls are nearly free (8 parallel agents: 156 s to under 4 s).
- The standalone bundle is about 40 MB smaller (no Qt translations or GTK theme plugin; binaries stripped).

### Fixed
- Opening a file larger than the live-capture frame limit silently dropped its oldest frames; files now keep every frame.
- The window did not pick up settings changed by the CLI or an agent when no settings file existed yet at startup.
- CSV files containing NUL bytes crashed loading on Python 3.10 instead of reporting a malformed file.
- Replay ran below the configured rate on machines whose timers wake late (macOS); the rate cap is now anchored to the schedule.
- pcapng packet comments (direction, dataset labels, notes) are read back, so attack labels survive a save and reload.
- The protocol tree no longer hides the text of the selected row; the bus map no longer overlaps its columns.
- The undocumented 0x737/0x73F diagnostic pair is no longer reported as a security finding once it is learned as an ISO-TP channel.

## [0.1.0] - 2026-12-13

### Added
- Desktop GUI in the Wireshark three-pane layout: virtualized packet list, protocol tree, bytes pane with a reassembled ISO-TP tab, display filter bar with field completion and live validation, Graphite and Paper themes, vector icons.
- Docks: bus map (cansniffer-style grouped view with fading change highlights), plot (fields and raw 8/16-bit windows), expert information, diagnostic transactions, notes, agent activity, and the virtual vehicle cluster with ICSim-style controls.
- Settings window generated from one schema; every change applies live, including changes made from the CLI or by an agent.
- Capture sources: SocketCAN (CAN FD, error frames, kernel timestamps), LAWICEL/SLCAN serial in listen-only mode, socketcand over TCP, python-can (PEAK, Kvaser, Vector, IXXAT, gs_usb and more), offline file playback, and a seeded virtual vehicle with four difficulty levels and labelled attack scenarios.
- Dissectors: CAN and CAN FD, error-frame classes, ISO-TP with reassembly and pair learning from the FF/FC/CF handshake, UDS, KWP2000 service names, OBD-II with PID formulas, DTC and VIN decoding, SAE J1939, CANopen, DBC signals, and user-defined protocols from JSON.
- Display filters in Wireshark syntax compiled through a whitelisted Python AST, with byte slices, bit masks, sets and ranges, regex and Decode As.
- Analysis: per-id statistics, exact bus load with real CRC-15 and bit stuffing, field inference (counters, nine checksum models, flags, enums, signals), baseline versus action diff, correlation against OBD PIDs, DBC signals or a CSV, c0f-style passive fingerprinting, expert findings that double as a timing and content IDS with precision and recall against labelled datasets, request/response pairing, and replay bisection.
- Replay: armed, rate-capped, stoppable replay with original timing, speed factor, in/out points and looping; physical buses need explicit confirmation.
- Formats: pcap and pcapng with LINKTYPE_CAN_SOCKETCAN (opens in Wireshark, keeps labels, direction and notes), candump, Vector ASC, CSV, SavvyCAN GVRET, HCRL car-hacking datasets, and BLF/TRC through python-can.
- CLI with read, capture, sniff, stats, infer, diff, correlate, fingerprint, expert, transactions, convert, replay, bisect, simulate, vin, dtc, fields, config and protocol commands.
- MCP server with 48 tools, 5 guided-investigation prompts and resources; live capture sessions; replay tools only with `--allow-replay`; path sandbox; attaches to a running window to share filters, selections and notes with the human.
- Standalone bundles built with PyInstaller (GUI and CLI executables in one folder) and a user-level Linux installer.
