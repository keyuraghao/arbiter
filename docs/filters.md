# Display filters

Display filters use Wireshark's syntax. The same filters work in the GUI filter bar, in `arbiter read -Y`, in `convert`, `replay` and every MCP tool that takes `display_filter`.

## Syntax

| Form | Example |
|---|---|
| Field present / protocol present | `uds`, `obd.vin`, `can.err` |
| Boolean field | `can.extended`, `can.rtr`, `uds.reply` |
| Compare | `can.id == 0x7e8`, `obd.value > 3000`, `can.dlc < 8` |
| Word operators | `eq ne lt le gt ge`, `and or not` |
| Combine | `uds.nrc && can.id == 0x7e8`, `!isotp`, `(a or b) and c` |
| Byte index | `can.data[0] == 0x10`, `can.data[-1] == 0xff` |
| Byte slice (end exclusive) | `can.data[1:3] == 0b:89` |
| Bit mask | `can.data[0] & 0xf0 == 0x10`, `can.id & 0x700 == 0x500` |
| Byte strings | `can.data == de:ad:be:ef`, `can.data contains be:ef` |
| Sets and ranges | `can.id in {0x100..0x1ff 0x7df}`, `can.id not in {0x7e8}` |
| Text | `uds.service contains "Security"`, `uds.nrc.name matches "^service"` (regex, case-insensitive) |

A comparison holds when any occurrence of a repeated field satisfies it. `!=` holds when no occurrence equals the value. Numbers may be hex (`0x7E8`), decimal or binary (`0b1010`).

## Fields

`arbiter fields` lists all fields; `arbiter fields uds.` lists one protocol. The main families:

- `frame.*`: `number`, `time`, `time_relative`, `label` (dataset ground truth).
- `can.*`: `id`, `extended`, `rtr`, `fd`, `brs`, `esi`, `dlc`, `len`, `data`, `channel`, `dir` (`rx`/`tx`), `period` (ms since the previous frame with this ID), `err.class`, `err.tx_count`, `err.rx_count`.
- `isotp.*`: `type` (SF FF CF FC), `len`, `sn`, `fc.status`, `fc.bs`, `fc.stmin`, `ext_addr`, `padding`, `reassembled`, `frames`, `error`.
- `uds.*`: `sid`, `service`, `reply`, `negative`, `subfunction`, `session`, `reset`, `did`, `did.name`, `did.value`, `text`, `vin`, `sa.level`, `sa.seed`, `sa.key`, `nrc`, `nrc.name`, `rejected_sid`, `dtc`, `memory.address`, `memory.size`, `routine`, `block_counter`, `control`, `data`.
- `obd.*`: `mode`, `reply`, `pid`, `pid.name`, `value`, `unit`, `dtc`, `dtc.count`, `infotype`, `vin`, `vin.manufacturer`, `vin.model_year`, `nrc`.
- `j1939.*`: `priority`, `pgn`, `pgn.name`, `src`, `dst`, `spn`, `spn.name`.
- `canopen.*`: `function`, `node`, `nmt`, `state`, `sdo.index`, `sdo.subindex`, `emcy`.
- `dbc.message` and `dbc.<SignalName>` for every signal of a loaded DBC.
- `<name>.message` and `<name>.<field>` for every user-defined protocol.

## Useful filters

| Question | Filter |
|---|---|
| Every diagnostic exchange | `uds \|\| obd` |
| Failed requests | `uds.negative` |
| Security access attempts | `uds.sid == 0x27` |
| Writes, downloads and routines | `uds.sid in {0x2e 0x3d 0x34 0x36 0x31}` |
| Engine RPM answers above 3000 | `obd.pid == 0x0c && obd.value > 3000` |
| Frames that arrived faster than half their period | `can.period < 5` |
| Bus problems | `can.err` |
| Truck engine speed | `j1939.pgn == 61444` |
| Injected frames in a labelled dataset | `frame.label == "T"` |

## Capture filters

Capture filters decide what is stored at all. They are hex ID/mask terms in cansniffer style: `+7E0/7F0` keeps IDs 0x7E0 to 0x7EF, `-100` drops 0x100. With any `+` term a frame must match one of them; `-` terms then remove matches.

## Safety

Filters are parsed with Python's `ast` module and compiled against a whitelist of node types into closures. They are never passed to `eval`; names, calls, attributes and lambdas other than field references are rejected.
