Arbiter - CAN bus analyzer for vehicle security research

  arbiter-gui     the desktop application (double-click, or run it)
  arbiter         the command line and the MCP server for AI agents ("arbiter --help", "arbiter mcp --help")

Linux:   ./install.sh puts both on your PATH and adds a menu entry (no root). ./uninstall.sh removes them.
         Live SocketCAN capture needs a CAN interface, e.g. "sudo ip link add vcan0 type vcan && sudo ip link set up vcan0".
macOS:   drag Arbiter.app to Applications. The command line is inside it: Arbiter.app/Contents/MacOS/arbiter
         The app is not notarised. If macOS blocks it, run: xattr -dr com.apple.quarantine Arbiter.app
Windows: unzip anywhere and run arbiter-gui.exe. USB adapters work through SLCAN (COM ports) or python-can drivers.

No hardware? Start a capture on "Virtual vehicle".  Documentation: https://github.com/keyuraghao/arbiter
