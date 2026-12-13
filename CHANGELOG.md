# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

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
