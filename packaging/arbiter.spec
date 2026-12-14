# PyInstaller spec: one folder bundle holding two executables that share their libraries.
#   arbiter-gui  windowed desktop app
#   arbiter      CLI and MCP server (console)
import re
import sys
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

ROOT = Path(SPECPATH).parent
VERSION = re.search(r'__version__ = "([^"]+)"', (ROOT / "src" / "arbiter" / "__init__.py").read_text()).group(1)
# Windows and macOS embed the icon in the executable; without it PyInstaller falls back to its own generic one, so a
# missing file is a build error. Regenerate with scripts/make_icons.py. Linux takes its icon from the .desktop entry.
ICON = {"win32": str(ROOT / "packaging" / "arbiter.ico"), "darwin": str(ROOT / "packaging" / "arbiter.icns")}.get(sys.platform)
if ICON and not Path(ICON).exists():
    raise SystemExit(f"missing app icon {ICON}: run scripts/make_icons.py")

hidden = collect_submodules("arbiter") + collect_submodules("mcp") + collect_submodules("mcp_types") + ["serial.tools.list_ports"]
datas = collect_data_files("arbiter") + collect_data_files("mcp")

# Qt modules Arbiter never uses: leaving them out keeps the bundle small.
qt_excludes = [f"PySide6.{m}" for m in (
    "QtWebEngineCore", "QtWebEngineWidgets", "QtWebEngineQuick", "QtWebChannel", "Qt3DCore", "Qt3DRender", "Qt3DInput", "Qt3DLogic",
    "Qt3DAnimation", "Qt3DExtras", "QtQuick", "QtQuick3D", "QtQuickWidgets", "QtQml", "QtMultimedia", "QtMultimediaWidgets", "QtPdf",
    "QtPdfWidgets", "QtCharts", "QtDataVisualization", "QtGraphs", "QtSql", "QtTest", "QtDesigner", "QtHelp", "QtOpenGL",
    "QtOpenGLWidgets", "QtPositioning", "QtLocation", "QtBluetooth", "QtNfc", "QtSensors", "QtSerialBus", "QtSerialPort", "QtTextToSpeech",
    "QtRemoteObjects", "QtScxml", "QtStateMachine", "QtSvg", "QtSvgWidgets", "QtUiTools", "QtXml", "QtConcurrent", "QtSpatialAudio",
    "QtHttpServer", "QtWebSockets", "QtWebView", "QtCanvasPainter")]
excludes = qt_excludes + ["tkinter", "matplotlib", "numpy", "pandas", "IPython", "pytest", "hypothesis", "cantools"]

a_gui = Analysis([str(ROOT / "packaging" / "entry_gui.py")], pathex=[str(ROOT / "src")], hiddenimports=hidden, datas=datas, excludes=excludes)
a_cli = Analysis([str(ROOT / "packaging" / "entry_cli.py")], pathex=[str(ROOT / "src")], hiddenimports=hidden, datas=datas, excludes=excludes)

# Drop what a CAN analyzer never needs: Qt translations and the GTK platform theme (which drags in GTK, GLib and friends).
_DROP = ("translations", "libqgtk3", "libgtk-3", "libgdk-3", "libatk", "libcairo-gobject", "libpangocairo", "libglycin")
for _a in (a_gui, a_cli):
    _a.datas = [d for d in _a.datas if not any(x in d[0] for x in _DROP)]
    _a.binaries = [b for b in _a.binaries if not any(x in b[0] for x in _DROP)]

pyz_gui = PYZ(a_gui.pure)
pyz_cli = PYZ(a_cli.pure)
exe_gui = EXE(pyz_gui, a_gui.scripts, [], exclude_binaries=True, name="arbiter-gui", console=False, icon=ICON, upx=False, strip=sys.platform != "win32")
exe_cli = EXE(pyz_cli, a_cli.scripts, [], exclude_binaries=True, name="arbiter", console=True, icon=ICON, upx=False, strip=sys.platform != "win32")
coll = COLLECT(exe_gui, a_gui.binaries, a_gui.datas, exe_cli, a_cli.binaries, a_cli.datas, name="arbiter", upx=False, strip=sys.platform != "win32")

if sys.platform == "darwin":
    app = BUNDLE(coll, name="Arbiter.app", icon=ICON, bundle_identifier="io.github.keyuraghao.arbiter",
                 info_plist={"NSHighResolutionCapable": True, "CFBundleShortVersionString": VERSION,
                             "CFBundleVersion": VERSION})
