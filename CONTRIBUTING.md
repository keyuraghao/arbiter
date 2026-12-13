# Contributing

## Set up

```bash
uv venv
uv pip install -e ".[dev]"
```

## Check your change

```bash
uv run ruff format src tests scripts
uv run ruff check src tests scripts
uv run mypy src/arbiter/core src/arbiter/mcp src/arbiter/cli.py src/arbiter/bridge
QT_QPA_PLATFORM=offscreen uv run pytest            # unit, property, integration, MCP and GUI tests
QT_QPA_PLATFORM=offscreen uv run pytest -m stress -s   # load and throughput tests (several minutes)
```

The SocketCAN tests create a `vcan0` inside an unprivileged network namespace (`unshare -rn`), so they run without root on most Linux systems and skip elsewhere. The Wireshark interop test runs when `tshark` is installed.

## Screenshots

Screenshots in `docs/screenshots` and the app icons are generated, never edited by hand:

```bash
xvfb-run -a -s "-screen 0 1920x1200x24" uv run python scripts/make_screenshots.py
```

## Layout

- `src/arbiter/core` is the engine: frames, formats, sources, dissectors, filters, the capture store, analysis and replay. It has no UI imports.
- `src/arbiter/cli.py`, `src/arbiter/mcp` and `src/arbiter/gui` are thin surfaces over the core. Logic that appears in a surface belongs in the core.
- Settings live in one schema (`core/settings.py`); the settings window, `arbiter config` and the MCP settings tools are all generated from it.

## Branches and pull requests

Work on a branch and open a pull request against `main`. Describe what changed and how you tested it. New dissectors need tests with real frames; new parsers need a fuzz test.

## Writing style

No hard wraps in prose (one line per paragraph, comment or bullet). No em dashes.
