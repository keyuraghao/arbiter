# Diagnostic discovery (active scanning)

Arbiter can actively probe a bus to find ECUs and their undocumented diagnostic surface: which UDS services they support, which diagnostic sessions they enter, and which data identifiers they will read out. This is the CaringCaribou workflow from Chapter 4 of The Car Hacker's Handbook, built in and guarded.

Unlike the rest of Arbiter, this **transmits**. It is the only discovery tool that does. It is off by default on the agent interface and always asks before it starts.

## Safety

- It does nothing until it is armed, and arming lasts for one scan.
- A **physical bus is refused** unless you confirm it explicitly (`--physical` on the CLI, a prompt in the GUI, `--allow-physical` for an agent). Virtual buses (the simulator, vcan, python-can virtual) need no confirmation.
- Every request is **rate-capped** (requests per second), and a scan can be stopped at any time.
- **State-changing services are not probed by default.** SecurityAccess, routine control, writes, download/upload and ECU reset are skipped unless you opt in (`--include-writes`, or `include_write_services=true`). Discovery of data identifiers only ever reads (service 0x22).
- Sessions discovery restores the default session when it finishes, so the ECU is left as it was found.

Never scan a vehicle that is moving or can move.

## How it decides what is supported

A real ECU answers an unsupported service with negative response code 0x11 (serviceNotSupported) and answers a supported service given a bad argument with a different code (incorrectMessageLength 0x13, requestOutOfRange 0x31, conditionsNotCorrect 0x22, ...). Arbiter reports a service as supported when it answers at all with anything other than serviceNotSupported, and a data identifier as present when service 0x22 returns its value.

## Try it without hardware

```bash
arbiter scan sim: --arm
```

The virtual vehicle has three ECUs: the main powertrain ECU on 0x7E0, the OBD functional address 0x7DF, and an undocumented body ECU on 0x737. The scan finds all three, their services and sessions, and their data identifiers, including ones outside the standard range (0x0102 on the body ECU, hardware/software/spare-part numbers on the main ECU).

## CLI

```bash
arbiter scan SOURCE [options]
```

| Option | Meaning |
|---|---|
| `--ids 7E0-7EF` | Arbitration id range(s) to probe for ECUs (hex). Default 0x700-0x7F7, or 0x18DAxxF1 with `--extended`. |
| `--did-start F180 --did-end F1FF` | Data identifier range to enumerate (hex). |
| `--extended` | 29-bit addressing. |
| `--include-writes` | Also probe state-changing services. Off by default. |
| `--rate 80` | Requests per second. |
| `--physical` | Confirm the target is a real vehicle bus. |
| `--arm` | Skip the interactive confirmation. |
| `--json` | Machine-readable output. |

Example against a real bus, reading only:

```bash
arbiter scan can0 --ids 7E0-7EF --physical --arm
```

## GUI

Start a capture on a bus that can transmit (the Virtual vehicle works with no hardware), then **Analyze > Discover ECUs and UDS services (active)**. Arbiter probes that bus and shows a table of ECUs with their services, sessions and data identifiers. Double-click a row to filter the packet list to that ECU's request and response ids.

## MCP (agents)

The tool is registered only when the server is started with `--allow-scan`:

```bash
arbiter mcp --allow ~/captures --allow-scan
```

Then an agent has `scan_diagnostics(source, ids?, did_start?, did_end?, extended?, include_write_services?, rate?)`. It refuses physical buses unless the server also runs with `--allow-physical`, and limits a single call's data-identifier range so a scan cannot run unbounded. The guided prompt `audit_diagnostics` pairs well with it.

## What it reports

For each responding ECU: its request and response ids, the services it supports (with the response each gave), the sessions it will enter, and the data identifiers it returned with their decoded text. The CLI `--json`, the GUI table and the MCP result all carry the same structure.
