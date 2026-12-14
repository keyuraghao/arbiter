"""Command line: tshark-style reading and capture, cansniffer-style live map, and every analysis as a subcommand."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

from . import __version__
from .core import formats, service
from .core.capture import CaptureFilter, CaptureStore, config_from_settings
from .core.filter import FilterError, compile_filter
from .core.settings import BY_KEY, SCHEMA, settings

app = typer.Typer(
    add_completion=True,
    no_args_is_help=True,
    rich_markup_mode="rich",
    help="Arbiter: CAN bus analyzer for vehicle security research. Run [bold]arbiter-gui[/] for the desktop app.",
)
config_app = typer.Typer(
    help="View and change settings (the same ones the GUI settings window shows).", no_args_is_help=True
)
protocol_app = typer.Typer(help="User-defined protocols for buses without a built-in dissector.", no_args_is_help=True)
app.add_typer(config_app, name="config")
app.add_typer(protocol_app, name="protocol")
console = Console()
err = Console(stderr=True, soft_wrap=True)

PROTO_STYLE = {
    "UDS": "bold magenta",
    "OBD-II": "bold cyan",
    "ISO-TP": "green",
    "J1939": "yellow",
    "CANopen": "yellow",
    "CAN ERR": "bold red",
    "DBC": "blue",
}


def _fail(msg: str, code: int = 2) -> None:
    err.print(f"[bold red]error:[/] {msg}")
    raise typer.Exit(code)


def _int(text: str | None) -> int | None:
    if text is None:
        return None
    try:
        return int(text, 16) if not text.lower().startswith("0x") else int(text, 0)
    except ValueError:
        _fail(f"{text!r} is not a hex id")
    return None


def _load(path: Path):
    if not path.exists():
        _fail(f"{path} does not exist")
    try:
        store, errors = service.open_capture(path)
    except (OSError, ValueError) as exc:
        _fail(f"cannot read {path}: {exc}")
    for e in errors:
        err.print(f"[yellow]warning:[/] {e}")
    return store


def _check_filter(text: str) -> None:
    try:
        compile_filter(text)
    except FilterError as exc:
        _fail(f"display filter: {exc}")


def _print_rows(rows: list[dict]) -> None:
    for r in rows:
        style = PROTO_STYLE.get(r["protocol"], "")
        line = Text(f"{r['no']:>7} {r['time']:>12.6f} {r['channel'][:10]:<10} {r['id']:>8} {r['protocol']:<7} ")
        line.append(r["info"], style=style)
        console.print(line, overflow="ellipsis", no_wrap=True, crop=True)


HEX_FIELDS = {
    "can.id",
    "uds.sid",
    "uds.rejected_sid",
    "uds.did",
    "uds.nrc",
    "obd.pid",
    "obd.mode",
    "j1939.src",
    "j1939.dst",
}


def _print_fields(store, idx: list[int], names: list[str], sep: str) -> None:
    """tshark -T fields: one CSV row per frame; repeated occurrences are joined with ';'."""
    from .core.dissect import FIELDS
    from .core.dissect import canopen as _c  # noqa: F401  (field registration)
    from .core.dissect import j1939 as _j  # noqa: F401
    from .core.filter import BASE_FIELDS, frame_resolver

    unknown = [n for n in names if n not in FIELDS]
    if unknown:
        _fail(f"unknown field(s): {', '.join(unknown)}; see `arbiter fields`")
    print(sep.join(names))
    deep = any(n not in BASE_FIELDS for n in names)

    def fmt(name: str, v) -> str:
        if isinstance(v, (bytes, bytearray)):
            return v.hex()
        if isinstance(v, bool):
            return "1" if v else "0"
        if isinstance(v, int) and name in HEX_FIELDS:
            return f"0x{v:X}"
        if isinstance(v, float):
            return f"{v:.6f}" if name == "frame.time" else f"{v:g}"
        return str(v)

    for i in idx:
        if deep:
            vals = store.dissect(i).fields()
            row = [";".join(fmt(n, v) for v in vals.get(n, [])) for n in names]
        else:
            get = frame_resolver(store.frame(i), i + 1)
            row = [";".join(fmt(n, v) for v in get(n)) for n in names]
        print(sep.join(row))


def _print_tree(d: dict) -> None:
    def add(node, item):
        child = node.add(item["label"])
        for c in item.get("children", []):
            add(child, c)

    t = Tree(f"[bold]Frame {d['index'] + 1}[/]  {d['protocol']}  {d['info']}")
    for item in d["tree"]:
        add(t, item)
    console.print(t)
    if d.get("reassembled"):
        console.print(f"  Reassembled payload: {d['reassembled']}")


@app.command()
def version() -> None:
    """Print the version."""
    console.print(f"arbiter {__version__}")


@app.callback(invoke_without_command=True)
def _root(
    ctx: typer.Context, show_version: bool = typer.Option(False, "--version", help="Print the version and exit.")
) -> None:
    if show_version:
        console.print(f"arbiter {__version__}")
        raise typer.Exit()


@app.command()
def sources() -> None:
    """List CAN interfaces, serial adapters and the virtual vehicle."""
    from .core.sources import list_sources

    t = Table("URI", "Name", "State", "Virtual")
    for s in list_sources():
        t.add_row(s["uri"], s["name"], s["state"], "yes" if s["virtual"] else "no")
    console.print(t)
    console.print("[dim]Also: socketcand:HOST:PORT/can0, pythoncan:INTERFACE:CHANNEL, file:PATH?speed=1[/]")


@app.command()
def read(
    path: Path,
    display_filter: str = typer.Option("", "-Y", "--filter", help="Display filter, e.g. 'uds && can.id == 0x7e8'."),
    count: int = typer.Option(0, "-c", help="Stop after this many matching frames (0 = all)."),
    verbose: bool = typer.Option(False, "-V", help="Print the full protocol tree of each frame."),
    as_json: bool = typer.Option(False, "--json", help="Emit JSON lines."),
    fields: str = typer.Option(
        "", "-e", "--fields", help="Print these fields as CSV, like tshark -T fields: -e frame.time,can.id,obd.value"
    ),
    separator: str = typer.Option(",", "--sep", help="Separator for --fields output."),
) -> None:
    """Read a capture file and print frames (like tshark -r)."""
    _check_filter(display_filter)
    store = _load(path)
    idx = store.select(display_filter) if display_filter else list(range(store.count))
    if count:
        idx = idx[:count]
    if fields:
        _print_fields(store, idx, [f.strip() for f in fields.split(",") if f.strip()], separator)
        return
    if as_json:
        for i in idx:
            print(json.dumps(store.dissect(i).to_dict() if verbose else service.frame_rows(store, [i])[0]))
        return
    if verbose:
        for i in idx:
            _print_tree(store.dissect(i).to_dict())
        return
    _print_rows(service.frame_rows(store, idx))
    err.print(f"[dim]{len(idx)} of {store.count} frames[/]")


@app.command()
def capture(
    source: str = typer.Argument(..., help="Source URI, e.g. can0, sim:, slcan:/dev/ttyACM0?bitrate=500000."),
    write: Path | None = typer.Option(None, "-w", help="Save the capture (.pcapng, .log, .asc, .csv, .pcap)."),
    duration: float = typer.Option(0.0, "-a", "--duration", help="Stop after this many seconds (0 = until Ctrl+C)."),
    count: int = typer.Option(0, "-c", help="Stop after this many frames."),
    display_filter: str = typer.Option("", "-Y", "--filter", help="Only print frames matching this display filter."),
    capture_filter: str = typer.Option("", "-f", help="Capture filter: '+7E0/7F0 -100' (hex id/mask)."),
    quiet: bool = typer.Option(False, "-q", help="Do not print frames, only the final count."),
) -> None:
    """Capture live traffic (like tshark -i)."""
    from .core.session import CaptureSession
    from .core.sources import SourceError

    _check_filter(display_filter)
    s = settings()
    cfg, errors = config_from_settings(s)
    for e in errors:
        err.print(f"[yellow]warning:[/] {e}")
    store = CaptureStore(cfg, s.get("capture.max_frames"))
    try:
        store.capture_filter = CaptureFilter(capture_filter or s.get("capture.capture_filter"))
    except ValueError as exc:
        _fail(str(exc))
    flt = compile_filter(display_filter)
    printed = [0]

    def on_new(start: int, n: int) -> None:
        if quiet:
            return
        idx = [i for i in range(start, start + n) if not display_filter or store._matches(i, flt)]
        _print_rows(service.frame_rows(store, idx))
        printed[0] += len(idx)

    store.subscribe(on_new)
    try:
        sess = CaptureSession(source, store, max_seconds=duration or None, max_frames=count or None).start()
    except (SourceError, ValueError) as exc:
        _fail(str(exc))
    err.print(f"[dim]Capturing on {sess.source.describe()} ... Ctrl+C to stop[/]")
    try:
        while sess.running:
            sess.wait(0.2)
    except KeyboardInterrupt:
        pass
    finally:
        sess.stop()
    if sess.error:
        err.print(f"[red]{sess.error}[/]")
    if write:
        n = store.save(write)
        err.print(f"[green]saved {n} frames to {write}[/]")
    err.print(f"[dim]{store.count} frames captured[/]")


@app.command()
def sniff(
    source: str = typer.Argument(..., help="Source URI."),
    filter_ids: str = typer.Option("", "-f", help="Capture filter '+7E0/7F0 -100'."),
    hide_static: bool = typer.Option(True, help="Hide ids whose payload never changed (cansniffer -q behaviour)."),
    duration: float = typer.Option(0.0, "-a", help="Stop after this many seconds."),
) -> None:
    """Live grouped view: one row per id, changed bytes lit (cansniffer -c)."""
    from .core.analysis.stats import BusMap
    from .core.session import CaptureSession
    from .core.sources import SourceError

    store = CaptureStore(max_frames=200000)
    try:
        store.capture_filter = CaptureFilter(filter_ids)
    except ValueError as exc:
        _fail(str(exc))
    bm = BusMap()

    def feed(start: int, n: int) -> None:
        for i in range(max(start, store.base), start + n):
            f = store.frame(i)
            if not f.error:
                bm.add(f)

    store.subscribe(feed)
    try:
        sess = CaptureSession(source, store, max_seconds=duration or None).start()
    except (SourceError, ValueError) as exc:
        _fail(str(exc))
    fade = settings().get("display.change_fade_ms") / 1000

    def render() -> Table:
        t = Table("ID", "Count", "Period ms", "Data", "ASCII", box=None, header_style="bold")
        now = bm.last
        for st in bm.sorted():
            if hide_static and not any(st.byte_changes):
                continue
            data = Text()
            for i, b in enumerate(st.data):
                lit = i < len(st.changed_at) and now - st.changed_at[i] < fade and st.byte_changes[i]
                data.append(f"{b:02X} ", style="bold black on #e8a33d" if lit else "")
            t.add_row(
                st.id_str,
                str(st.count),
                f"{st.period * 1000:.1f}",
                data,
                "".join(chr(c) if 32 <= c < 127 else "." for c in st.data),
            )
        t.caption = f"{bm.total} frames, {len(bm.ids)} ids, {sess.rate():.0f} fps"
        return t

    try:
        with Live(render(), console=console, refresh_per_second=10) as live:
            while sess.running:
                time.sleep(0.1)
                live.update(render())
    except KeyboardInterrupt:
        pass
    finally:
        sess.stop()


@app.command()
def stats(
    path: Path,
    display_filter: str = typer.Option("", "-Y", "--filter"),
    sort: str = typer.Option("id", help="id, count, period or changes."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Per-id statistics and exact bus load."""
    _check_filter(display_filter)
    store = _load(path)
    res = service.id_statistics(store, display_filter)
    if as_json:
        print(json.dumps(res, indent=2))
        return
    key = {
        "count": lambda r: -r["count"],
        "period": lambda r: r["period_ms"] or 1e9,
        "changes": lambda r: -sum(r["byte_changes"]),
    }.get(sort)
    rows = sorted(res["table"], key=key) if key else res["table"]
    t = Table("ID", "Count", "Share %", "Rate Hz", "Period ms", "Jitter ms", "DLC", "Last data")
    for r in rows:
        t.add_row(
            r["id"],
            str(r["count"]),
            f"{r['share_pct']:.2f}",
            f"{r['rate_hz']:.1f}",
            f"{r['period_ms']:.2f}",
            f"{r['jitter_ms']:.2f}",
            ",".join(map(str, r["dlc"])),
            r["last_data"],
        )
    console.print(t)
    console.print(
        f"{res['frames']} frames, {res['ids']} ids over {res['duration_s']:.2f} s; bus load avg {res['busload_avg_pct']}% "
        f"peak {res['busload_peak_pct']}% at {res['bitrate']} bit/s"
    )


@app.command()
def infer(
    path: Path,
    can_id: str | None = typer.Option(None, "--id", help="Only this id (hex)."),
    dbc_out: Path | None = typer.Option(None, "--dbc", help="Write the inferred fields as a DBC skeleton."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Infer counters, checksums, flags and signals per id."""
    store = _load(path)
    cid = _int(can_id)
    res = service.infer_signals(store, cid)
    if dbc_out:
        n = service.inferred_dbc(store, dbc_out, cid)
        err.print(f"[green]wrote {n} signals to {dbc_out}[/]")
    if as_json:
        print(json.dumps(res, indent=2))
        return
    for r in res:
        interesting = [f for f in r["fields"] if f["kind"] != "constant"]
        if not interesting:
            continue
        console.print(f"[bold]{r['id']}[/] ({r['frames']} frames, {r['length']} bytes)")
        for f in interesting:
            console.print(
                f"   {f['kind']:<9} byte {f['byte']} bits {f['start_bit']}+{f['length']}  {f['detail']}  [dim](conf {f['confidence']})[/]"
            )


@app.command()
def diff(
    baseline: Path, action: Path, top: int = typer.Option(15), as_json: bool = typer.Option(False, "--json")
) -> None:
    """What changed when you did the action? Compares a quiet baseline with a capture taken during the action."""
    res = service.diff_captures(_load(baseline), _load(action), top)
    if as_json:
        print(json.dumps(res, indent=2))
        return
    t = Table("Rank", "ID", "Kind", "Score", "Bits (byte.bit)", "Detail")
    for k, e in enumerate(res, 1):
        t.add_row(
            str(k),
            e["id"],
            e["kind"],
            f"{e['score']:.1f}",
            " ".join(f"{b['byte']}.{b['bit']}" for b in e["bits"][:12]),
            e["detail"],
        )
    console.print(t)


@app.command()
def correlate(
    path: Path,
    obd_pid: str | None = typer.Option(
        None, "--obd-pid", help="Use OBD-II mode 01 answers for this PID (hex) as reference."
    ),
    signal: str | None = typer.Option(None, "--signal", help="Use a DBC signal as reference."),
    ref_csv: Path | None = typer.Option(None, "--csv", help="Reference CSV of time,value."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Find which bytes carry a known quantity, with scale and offset."""
    store = _load(path)
    try:
        res = service.correlate(store, _int(obd_pid), signal, str(ref_csv) if ref_csv else None)
    except ValueError as exc:
        _fail(str(exc))
    if as_json:
        print(json.dumps(res, indent=2))
        return
    console.print(f"{res['reference_samples']} reference samples")
    if res["reference_samples"] < 4:
        console.print(
            "[yellow]Too few reference samples to correlate (need at least 4); capture longer while polling the PID.[/]"
        )
    elif not res["candidates"]:
        console.print("No byte window tracks the reference (|r| < 0.5).")
    for c in res["candidates"]:
        console.print(f"  {c['summary']}  [dim]suggested factor {c['suggested_factor']:g}[/]")


@app.command()
def fingerprint(
    path: Path,
    match: Path | None = typer.Option(None, "--match", help="Fingerprint database to match against."),
    save: Path | None = typer.Option(None, "--save", help="Add this fingerprint to a database."),
    make: str = typer.Option("Unknown"),
    model: str = typer.Option("Unknown"),
    year: str = typer.Option("Unknown"),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Passive vehicle fingerprint (c0f style) without transmitting a frame."""
    from .core.analysis import fingerprint as fpmod

    store = _load(path)
    res = service.fingerprint(store, str(match) if match else None)
    if save:
        fp = fpmod.fingerprint(store.snapshot())
        fp.make, fp.model, fp.year = make, model, year
        fpmod.FingerprintDB(save).add(fp)
        err.print(f"[green]added to {save}[/]")
    if as_json:
        print(json.dumps(res, indent=2))
        return
    console.print_json(json.dumps(res["c0f"]))
    for m in res.get("matches", []):
        console.print(f"  {m['score']:.3f}  {m['make']} {m['model']} {m['year']} {m['trim']}")


@app.command()
def expert(
    path: Path,
    severity: str = typer.Option("note", help="Minimum severity: chat, note, warn, error."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Expert findings and timing/content anomaly detection (scored against labels when the capture has them)."""
    store = _load(path)
    res = service.expert_info(store, min_severity=severity)
    if as_json:
        print(json.dumps(res, indent=2))
        return
    colours = {"chat": "dim", "note": "cyan", "warn": "yellow", "error": "bold red"}
    for f in res["findings"]:
        console.print(
            f"[{colours[f['severity']]}]{f['severity']:<5}[/] {f['group']:<11} #{f['frame_number'] or '-':<7} {f['summary']}"
            + (f"  (x{f['count']})" if f["count"] > 1 else "")
        )
    console.print(res["summary"])
    if "ids_evaluation" in res:
        console.print(f"IDS evaluation against labels: {res['ids_evaluation']}")


@app.command()
def transactions(path: Path, as_json: bool = typer.Option(False, "--json")) -> None:
    """Pair diagnostic requests with responses, with latency and outcome."""
    res = service.diagnostic_transactions(_load(path))
    if as_json:
        print(json.dumps(res, indent=2))
        return
    t = Table("Req #", "Resp #", "Ids", "Service", "Latency ms", "Outcome")
    for r in res:
        t.add_row(
            str(r["request_frame"]),
            str(r["response_frame"] or "-"),
            f"{r['request_id']} > {r['response_id'] or '?'}",
            r["service"],
            f"{r['latency_ms']:.1f}" if r["latency_ms"] is not None else "-",
            r["outcome"],
        )
    console.print(t)


@app.command()
def scan(
    source: str = typer.Argument(..., help="Source URI to probe, e.g. can0, sim:, slcan:/dev/ttyACM0?mode=normal."),
    ids: str = typer.Option(
        "",
        "--ids",
        help="Id range(s) to probe for ECUs, hex, e.g. '7E0-7EF' or '700-7FF'. Default: 0x700-0x7F7 (or 0x18DAxxF1 with --extended).",
    ),
    did_start: str = typer.Option("F180", "--did-start", help="First data identifier to enumerate (hex)."),
    did_end: str = typer.Option("F1FF", "--did-end", help="Last data identifier to enumerate (hex)."),
    extended: bool = typer.Option(False, "--extended", help="Use 29-bit addressing."),
    include_writes: bool = typer.Option(
        False,
        "--include-writes",
        help="Also probe state-changing services (SecurityAccess, routines, writes, reset). Off by default.",
    ),
    rate: float = typer.Option(80.0, "--rate", help="Requests per second."),
    physical: bool = typer.Option(False, "--physical", help="Confirm the target is a real vehicle bus."),
    arm: bool = typer.Option(False, "--arm", help="Skip the confirmation prompt."),
    as_json: bool = typer.Option(False, "--json"),
) -> None:
    """Discover ECUs and their undocumented UDS services, sessions and data identifiers (CaringCaribou-style probing).

    This transmits onto the bus. It refuses a physical bus without --physical, and never probes state-changing services
    unless you pass --include-writes. Try it against the virtual vehicle first: arbiter scan sim: --arm
    """
    try:
        did_range = (int(did_start, 16), int(did_end, 16))
    except ValueError:
        _fail("--did-start and --did-end must be hex")
    if not arm and not typer.confirm(f"Actively probe {source} by transmitting diagnostic requests?"):
        raise typer.Exit(1)
    from rich.progress import BarColumn, Progress, TextColumn, TimeRemainingColumn

    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeRemainingColumn(),
        console=err,
        transient=True,
    ) as bar:
        from rich.progress import TaskID

        tasks: dict[str, TaskID] = {}

        def on_progress(pr) -> None:
            if pr.phase not in tasks:
                tasks[pr.phase] = bar.add_task(pr.phase, total=pr.total)
            bar.update(tasks[pr.phase], completed=pr.done, total=pr.total, description=f"{pr.phase} ({pr.found} found)")

        try:
            report = service.scan_diagnostics(
                source, ids or None, did_range, extended, include_writes, rate, physical, on_progress
            )
        except ValueError as exc:
            _fail(str(exc))
        except KeyboardInterrupt:
            _fail("scan cancelled", 1)
    if as_json:
        print(json.dumps(report, indent=2))
        return
    resp = report["responders"]
    if not resp:
        console.print("No ECUs responded. Check the bitrate and that the bus is active.")
        return
    for r in resp:
        console.print(f"\n[bold]ECU {r['request_id']} -> {r['response_id']}[/]  (found with {r['found_with']})")
        svcs = report["services"].get(r["request_id"], [])
        if svcs:
            t = Table("Service", "Name", "Response", box=None)
            for sv in svcs:
                t.add_row(sv["service"], sv["name"], sv["response"])
            console.print(t)
        sess = report["sessions"].get(r["request_id"], [])
        if sess:
            console.print("  sessions: " + " ".join(sess))
        dids = report["data_identifiers"].get(r["request_id"], [])
        for d in dids:
            console.print(f"  DID {d['did']} {d['name']}: {d['text'] or d['value']}")
    err.print(
        f"[dim]{len(resp)} ECU(s); "
        + ("writes probed" if include_writes else "state-changing services skipped (use --include-writes)")
        + "[/]"
    )


@app.command()
def convert(src: Path, dst: Path, display_filter: str = typer.Option("", "-Y", "--filter")) -> None:
    """Convert between capture formats, optionally keeping only filtered frames."""
    _check_filter(display_filter)
    store = _load(src)
    try:
        n = store.save(dst, store.select(display_filter) if display_filter else None)
    except ValueError as exc:
        _fail(str(exc))
    err.print(f"[green]wrote {n} frames to {dst}[/]")


@app.command()
def replay(
    path: Path,
    target: str = typer.Argument(..., help="Where to replay, e.g. vcan0, sim:, slcan:COM3?mode=normal."),
    speed: float = typer.Option(1.0, help="1 = recorded timing, 2 = twice as fast, 0 = back to back."),
    loop: bool = typer.Option(False, help="Repeat until Ctrl+C."),
    start: int = typer.Option(1, help="First frame number (in point)."),
    end: int = typer.Option(0, help="Last frame number (out point, 0 = end)."),
    display_filter: str = typer.Option("", "-Y", "--filter", help="Replay only frames matching this filter."),
    max_rate: float = typer.Option(4000.0, help="Hard cap in frames per second."),
    arm: bool = typer.Option(False, "--arm", help="Skip the interactive arming prompt."),
    physical: bool = typer.Option(False, "--physical", help="Confirm that the target is a real vehicle bus."),
) -> None:
    """Replay recorded frames onto a bus (canplayer). Disarmed until confirmed."""
    from .core.replay import Replayer, ReplayError
    from .core.sources import SourceError, open_source

    _check_filter(display_filter)
    store = _load(path)
    idx = store.select(display_filter) if display_filter else list(range(store.count))
    idx = [i for i in idx if i + 1 >= start and (not end or i + 1 <= end)]
    frames = [store.frame(i) for i in idx]
    try:
        tgt = open_source(target)
        tgt.open()
    except (SourceError, ValueError) as exc:
        _fail(str(exc))
    try:
        rep = Replayer(frames, tgt, speed=speed, loop=loop, max_rate=max_rate, confirm_physical=physical)
    except ReplayError as exc:
        tgt.close()
        _fail(f"{exc}" + ("" if physical else " (pass --physical once you are sure)"))
    if not arm and not typer.confirm(f"Replay {len(frames)} frames onto {tgt.describe()}?"):
        tgt.close()
        raise typer.Exit(1)
    rep.arm().start()
    try:
        while rep.status.running:
            time.sleep(0.2)
            err.print(f"\r[dim]{rep.status.sent} sent, loop {rep.status.loops + 1}[/]", end="")
    except KeyboardInterrupt:
        rep.stop()
    finally:
        tgt.close()
    err.print(f"\n{rep.status.sent} frames replayed" + (f", error: {rep.status.error}" if rep.status.error else ""))


@app.command()
def bisect(
    path: Path,
    target: str,
    speed: float = typer.Option(1.0),
    stop_at: int = typer.Option(8, help="Stop when this few frames remain."),
    physical: bool = typer.Option(False, "--physical"),
) -> None:
    """Find the frame behind an action by replaying halves of a recording (the Figure 5-6 method)."""
    from .core.analysis.bisect import BisectSession
    from .core.replay import Replayer, ReplayError
    from .core.sources import SourceError, open_source

    store = _load(path)
    frames = store.snapshot()
    sess = BisectSession(frames, stop_at)
    try:
        tgt = open_source(target)
        tgt.open()
    except (SourceError, ValueError) as exc:
        _fail(str(exc))
    try:
        while not sess.done:
            lo, hi = sess.next_range()
            console.print(f"Replaying frames {lo + 1}-{hi} ({hi - lo} frames, about {sess.steps_left()} steps left)")
            try:
                Replayer(frames[lo:hi], tgt, speed=speed, confirm_physical=physical).arm().run()
            except ReplayError as exc:
                _fail(str(exc))
            sess.answer(typer.confirm("Did the action happen?"))
    finally:
        tgt.close()
    console.print(f"[bold]Narrowed to frames {sess.lo + 1}-{sess.hi}[/]")
    for ident, n in sess.candidates():
        console.print(f"  0x{ident}  x{n}")


@app.command()
def simulate(
    out: Path = typer.Option(Path("sim.pcapng"), "-o"),
    seconds: float = typer.Option(60.0),
    seed: int = typer.Option(1),
    level: int = typer.Option(1, help="0 no noise, 1 noise, 2 random ids, 3 random ids and byte positions."),
    attack: str = typer.Option("none", help="none, injection, dos or fuzzy (frames labelled R/T)."),
    answer_key: bool = typer.Option(False, "--answer-key", help="Print where the signals really are."),
) -> None:
    """Generate a capture from the built-in virtual vehicle."""
    from .core.sources.simulator import VehicleSimulator

    try:
        sim = VehicleSimulator(seed=seed, level=level, attack=attack)
    except ValueError as exc:
        _fail(str(exc))
    frames = sim.generate(seconds)
    try:
        n = formats.save(out, frames)
    except ValueError as exc:
        _fail(str(exc))
    err.print(f"[green]wrote {n} frames ({seconds:g} s) to {out}[/]")
    if answer_key:
        console.print_json(json.dumps(sim.answer_key()))


@app.command()
def vin(code: str) -> None:
    """Decode a VIN (manufacturer, region, model year, check digit)."""
    console.print_json(json.dumps(service.decode_vin_text(code)))


@app.command()
def dtc(code: str) -> None:
    """Decode a DTC, either 'P0068' or the two raw bytes '0068'."""
    try:
        console.print_json(json.dumps(service.decode_dtc_text(code)))
    except (ValueError, IndexError):
        _fail(f"{code!r} is not a DTC")


@app.command()
def fields(prefix: str = typer.Argument("", help="Only fields starting with this, e.g. uds.")) -> None:
    """List display filter fields."""
    from .core.dissect import FIELDS
    from .core.dissect import engine as _engine  # noqa: F401  (registers fields)
    from .core.dissect import j1939 as _j  # noqa: F401

    t = Table("Field", "Type", "Description")
    for k in sorted(FIELDS):
        if k.startswith(prefix):
            t.add_row(k, FIELDS[k].kind, FIELDS[k].name)
    console.print(t)


@config_app.command("list")
def config_list() -> None:
    """Show every setting and its current value."""
    s = settings()
    t = Table("Key", "Value", "Description")
    for o in SCHEMA:
        t.add_row(o.key, json.dumps(s.get(o.key)), o.label)
    console.print(t)
    console.print(f"[dim]{s.path}[/]")


@config_app.command("get")
def config_get(key: str) -> None:
    try:
        print(json.dumps(settings().get(key)))
    except KeyError as exc:
        _fail(str(exc))


@config_app.command("set")
def config_set(key: str, value: str) -> None:
    """Set a value, e.g. `arbiter config set capture.bitrate 250000`. Lists take comma separated values."""
    opt = BY_KEY.get(key)
    if opt is None:
        _fail(f"unknown setting {key!r}; see `arbiter config list`")
        return
    try:
        if opt.kind == "pathlist" and value:
            value = value.replace(",", ";" if sys.platform == "win32" else ":")
        new = settings().set(key, value)
    except ValueError as exc:
        _fail(str(exc))
    console.print(f"{key} = {json.dumps(new)}")


@config_app.command("reset")
def config_reset(key: str = typer.Argument(None)) -> None:
    try:
        settings().reset(key)
    except KeyError as exc:
        _fail(str(exc))
    console.print("reset " + (key or "all settings"))


@protocol_app.command("validate")
def protocol_validate(path: Path) -> None:
    """Check a protocol definition file and list the filter fields it adds."""
    from .core.dissect import custom

    try:
        proto = custom.load(path)
    except (OSError, custom.ProtocolError) as exc:
        _fail(str(exc))
    console.print(f"[green]ok[/] {proto.title}: {len(proto.messages)} message(s)")
    for m in proto.messages:
        console.print(
            f"  {m.name}: id 0x{m.can_id:X} mask 0x{m.mask:X} -> "
            + ", ".join(f"{proto.name}.{f.name}" for f in m.fields)
        )


@protocol_app.command("new")
def protocol_new(path: Path, name: str = typer.Option("myproto")) -> None:
    """Write a starter protocol definition to edit."""
    from .core.dissect import custom

    template = {
        "name": name,
        "title": name.replace("_", " ").title(),
        "messages": [
            {
                "name": "Status",
                "id": "0x123",
                "mask": "0x7FF",
                "summary": "speed={speed} gear={gear}",
                "fields": [
                    {"name": "speed", "start_byte": 0, "length": 16, "endian": "big", "scale": 0.01, "unit": "km/h"},
                    {"name": "gear", "start_bit": 16, "length": 4, "values": {"0": "P", "1": "R", "2": "N", "3": "D"}},
                ],
            }
        ],
    }
    custom.from_dict(template)
    path.write_text(json.dumps(template, indent=2), encoding="utf-8")
    console.print(f"wrote {path}; add it with `arbiter config set dissect.protocol_files {path}`")


@protocol_app.command("add")
def protocol_add(path: Path) -> None:
    """Validate a protocol file and enable it."""
    from .core.dissect import custom

    try:
        custom.load(path)
    except (OSError, custom.ProtocolError) as exc:
        _fail(str(exc))
    s = settings()
    files = s.get("dissect.protocol_files")
    if str(path.resolve()) not in files:
        files.append(str(path.resolve()))
        s.set("dissect.protocol_files", files)
    console.print(f"enabled {path}")


@app.command()
def mcp(
    transport: str = typer.Option("stdio", help="stdio, streamable-http or sse."),
    host: str = typer.Option("127.0.0.1"),
    port: int = typer.Option(8765),
    allow: list[Path] = typer.Option([], "--allow", help="Directory the agent may read and write (repeatable)."),
    allow_replay: bool = typer.Option(
        False, "--allow-replay", help="Expose replay tools (virtual targets only unless --allow-physical)."
    ),
    allow_physical: bool = typer.Option(
        False, "--allow-physical", help="Let agents replay onto physical buses (needs --allow-replay)."
    ),
    preopen: list[Path] = typer.Argument(None, help="Captures to open at start."),
) -> None:
    """Start the MCP server for AI agents."""
    try:
        from .mcp.server import run
    except ImportError as exc:
        _fail(f"the MCP server needs the mcp extra: pip install 'arbiter-can[mcp]' ({exc})")
    run(
        transport=transport,
        host=host,
        port=port,
        allow=[str(a) for a in allow],
        allow_replay=allow_replay,
        allow_physical=allow_physical,
        preopen=[str(p) for p in preopen or []],
    )


@app.command()
def gui(path: Path | None = typer.Argument(None)) -> None:
    """Open the desktop application."""
    try:
        from .gui.app import main as gui_main
    except ImportError as exc:
        _fail(f"the GUI needs the gui extra: pip install 'arbiter-can[gui]' ({exc})")
    sys.exit(gui_main([str(path)] if path else []))


def main() -> None:
    try:
        app()
    except BrokenPipeError:  # `arbiter read x | head`
        sys.stderr.close()


if __name__ == "__main__":
    main()
