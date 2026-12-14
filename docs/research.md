# How The Car Hacker's Handbook maps to Arbiter

Arbiter was built as a hobby project, working through Craig Smith's *The Car Hacker's Handbook* (No Starch Press, 2016) and turning each CAN workflow into a tool so it could be explored hands-on. This page is the cross-reference back to the book.

| Chapter | Topic in the book | In Arbiter |
|---|---|---|
| 1 | Threat models; CAN as an attack surface | Expert findings flag the CAN-level threats the chapter lists (injection, unknown devices, diagnostic abuse) |
| 2 | CAN frame layout, standard and extended IDs, ISO-TP, CANopen, GMLAN, OBD-II pins, bus speeds | CAN/CAN FD dissector, ISO-TP reassembly, CANopen via Decode As, bit-rate setting for bus load |
| 3 | SocketCAN, can-utils, slcand, vcan, socketcand, Kayak, the `can_frame` struct | SocketCAN source (raw sockets, FD, error frames), SLCAN source, socketcand source, candump/ASC/Kayak formats, `capture`/`sniff`/`replay` mirror candump/cansniffer/canplayer |
| 4 | DTC format, UDS services and NRC table, modes and PIDs, VIN query, CaringCaribou discovery, tester present, SecurityAccess | UDS and OBD-II dissectors with the full NRC table, DTC and VIN decoding, diagnostic transactions, SecurityAccess seeds and keys as filter fields, ISO-TP pair learning that finds undocumented diagnostic channels passively |
| 5 | Locating the bus, Wireshark and candump, grouping by ID, record and playback, the door-unlock flow (Fig. 5-6), tachometer, ICSim and its difficulty levels, OpenXC, fuzzing caveats | Bus map, display filters, armed replay, replay bisection, baseline/action diff, correlation, the virtual vehicle with ICSim's levels and seeds; fuzzing deliberately left out |
| 6 | Seed-key algorithms, comparing ROMs, table data | SecurityAccess seed/key extraction and brute-force detection; the simulator's ECU implements a seed-key exchange to study |
| 7 | Test benches, RPM signal 0x110 bytes 2-3, `0xB89 / 4 = 738.25` rpm, DTC P0068 | The simulator reproduces 0x110 and P0068; correlation recovers the factor 0.25 automatically |
| 11 | VIN decoding and model years (Table 11-1), passive fingerprinting with c0f, responsible exploitation | VIN decoder with check digit, c0f-format fingerprinting and matching; replay requires arming and refuses physical buses by default |
| A | Tools of the trade: Wireshark, Kayak, SavvyCAN, CaringCaribou, c0f, UDSim, Octane | Arbiter combines their analysis roles in one passive-first tool with an agent interface |
| B | Diagnostic modes and PIDs | OBD-II PID table with formulas, UDS service table |

## Reproducing the book's examples

```bash
arbiter dtc 0068                                       # P0068, Chapter 7
arbiter vin 1G1ZT53826F109149                          # 2006 Chevrolet, Chapter 4
arbiter simulate -o bench.pcapng --seconds 60
arbiter correlate bench.pcapng --obd-pid 0C            # 0x110 bytes 1-2 x 0.25, Chapter 7
arbiter read bench.pcapng -Y "uds.nrc.name == \"serviceNotSupported\""   # 7E8 03 7F 11 11, Chapter 4
```

## Ideas to explore with Arbiter

- Evaluate timing-based intrusion detection on public datasets (HCRL car-hacking, ROAD) by sweeping `analysis.injection_ratio` and `analysis.expert_learn_seconds` with `arbiter expert --json`.
- Compare checksum and counter prevalence across vehicles with `arbiter infer --json`.
- Study fingerprint stability across drives and vehicle states with `arbiter fingerprint --save/--match`.
- Let an agent reverse-engineer an unseen simulator level end to end through MCP and measure how many replays it needs.
