# CLI reference

`arbiter --help` lists every command; `arbiter <command> --help` explains one. Frames are printed to stdout; progress and errors go to stderr, so output pipes cleanly. Every analysis command accepts `--json`.

| Command | What it does |
|---|---|
| `arbiter sources` | List SocketCAN interfaces, USB serial adapters and the virtual vehicle |
| `arbiter capture SRC [-w FILE] [-a SECS] [-c N] [-Y FILTER] [-f CAPFILTER] [-q]` | Capture live traffic, like `tshark -i` |
| `arbiter sniff SRC [-f CAPFILTER]` | Live grouped view with changed bytes lit, like `cansniffer -c` |
| `arbiter read FILE [-Y FILTER] [-c N] [-V] [--json] [-e FIELDS] [--sep ,]` | Print frames; `-V` prints the protocol tree; `-e can.id,obd.value` prints fields as CSV like `tshark -T fields` |
| `arbiter stats FILE [--sort count\|period\|changes]` | Per-ID statistics and exact bus load |
| `arbiter infer FILE [--id ID] [--dbc OUT]` | Counters, checksums, flags and signals; optionally a DBC skeleton |
| `arbiter diff BASELINE ACTION` | Rank the bits that changed during an action |
| `arbiter correlate FILE --obd-pid 0C \| --signal NAME \| --csv REF` | Find the bytes that carry a known value and their scale |
| `arbiter scan SOURCE [--ids 7E0-7EF] [--did-start F180 --did-end F1FF] [--extended] [--include-writes] [--rate 80] [--physical] [--arm]` | Actively discover ECUs and their undocumented UDS services, sessions and data identifiers (transmits) |
| `arbiter fingerprint FILE [--match DB] [--save DB --make ...]` | Passive c0f-style fingerprint |
| `arbiter expert FILE [--severity warn]` | Expert findings; precision and recall when the capture is labelled |
| `arbiter transactions FILE` | Diagnostic request/response pairs |
| `arbiter convert IN OUT [-Y FILTER]` | Convert between formats, optionally filtered |
| `arbiter replay FILE TARGET [--speed X] [--loop] [--start N] [--end N] [-Y FILTER] [--arm] [--physical]` | Replay onto a bus, like `canplayer` |
| `arbiter bisect FILE TARGET` | Interactive replay bisection |
| `arbiter simulate [-o FILE] [--seconds S] [--seed N] [--level 0-3] [--attack none\|injection\|dos\|fuzzy] [--answer-key]` | Generate a capture from the virtual vehicle |
| `arbiter vin VIN` / `arbiter dtc CODE` | Decode a VIN or a DTC |
| `arbiter fields [PREFIX]` | List display filter fields |
| `arbiter config list\|get\|set\|reset` | Settings (the same ones the GUI shows) |
| `arbiter protocol new\|validate\|add FILE` | User-defined protocols |
| `arbiter mcp [--allow DIR] [--allow-replay] [--transport ...]` | Start the MCP server |
| `arbiter gui [FILE]` | Open the desktop app |

Shell completion: `arbiter --install-completion` (bash, zsh, fish, PowerShell).

## Examples

```bash
# What diagnostic traffic is on this bus?
arbiter read log.asc -Y "uds || obd" 
arbiter transactions log.asc

# Export decoded RPM answers for plotting or further analysis
arbiter read drive.pcapng -Y "obd.pid == 0x0c && obd.reply" -e frame.time,obd.value > rpm.csv

# Which bytes changed when I unlocked the car?
arbiter capture can0 -a 10 -w quiet.pcapng          # do nothing
arbiter capture can0 -a 10 -w unlock.pcapng         # press unlock a few times
arbiter diff quiet.pcapng unlock.pcapng

# Confirm by replaying only the winning ID onto the bus
arbiter replay unlock.pcapng can0 -Y "can.id == 0x19b" --physical

# Evaluate the intrusion detector on a public dataset
arbiter config set analysis.injection_ratio 0.4
arbiter expert car_hacking_dataset/RPM_dataset.csv --json | jq .ids_evaluation
```

Replay asks for confirmation unless `--arm` is given, and refuses a physical bus without `--physical`.
