# Security

## Reporting a vulnerability

Open a private security advisory on the repository (Security tab, "Report a vulnerability"), or email the maintainer listed in `pyproject.toml`. Please include a capture or a command that reproduces the problem. You will get an answer within a week.

## Security posture

Arbiter is a research tool that can be connected to real vehicles. Its defaults are chosen so that analysis never disturbs a bus by accident.

- **Passive by default.** Capturing never transmits. Serial adapters open in listen-only mode, so the adapter does not even acknowledge frames.
- **Replay is explicit.** Nothing is transmitted until replay is armed for that one run. Every replay has a frame-rate cap. Replaying onto a physical bus needs a second confirmation (`--physical` on the CLI, a checkbox in the GUI). Error frames are never replayed. Stop halts immediately.
- **No fuzzing, no brute forcing.** Arbiter does not ship tools that generate random traffic onto a bus or guess security-access keys. It detects such activity instead.
- **Active diagnostic discovery is guarded.** The one transmitting discovery tool (`arbiter scan`, the GUI's Discover ECUs action, the MCP `scan_diagnostics` tool) sends standard diagnostic requests to enumerate ECUs, services, sessions and data identifiers. It is armed per scan, rate-capped and stoppable; it refuses a physical bus without explicit confirmation; it never probes state-changing services (SecurityAccess, routine control, writes, download, reset) unless you opt in; and for agents it exists only when the server is started with --allow-scan.
- **Agents are sandboxed.** The MCP server reads and writes files only inside the directories passed with `--allow` (or `ARBITER_ALLOWED_PATHS`), after resolving symlinks and `..`. Replay tools exist only when the server is started with `--allow-replay`, and then only for virtual buses unless `--allow-physical` is also given. HTTP transports bind to 127.0.0.1.
- **The GUI bridge is local and per user.** The window listens on 127.0.0.1 on a random port and requires a random token stored in a file only the current user can read.
- **Untrusted input.** Capture files, DBC files, protocol definitions and display filters are treated as untrusted. Parsers are fuzzed with Hypothesis; display filters are compiled through a whitelisted AST and never evaluated.
- **No telemetry.** Arbiter makes no network connections except the ones you configure (socketcand, MCP HTTP).

Never inject frames into a vehicle that is moving or can move. Put it in park, set the brake, and preferably lift it, as the Car Hacker's Handbook advises.
