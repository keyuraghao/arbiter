# Capture sources and file formats

## Sources

Sources are named by URI everywhere: the GUI capture dialog, `arbiter capture`, `arbiter replay` targets and the MCP `start_live_capture` tool.

| URI | Source | Platforms |
|---|---|---|
| `can0`, `vcan0`, `socketcan:can0` | Linux SocketCAN raw socket. CAN FD and error frames are enabled; timestamps come from the kernel. Frames sent by other programs on this machine are marked TX. | Linux |
| `slcan:/dev/ttyACM0?bitrate=500000`, `slcan:COM3` | LAWICEL/SLCAN serial adapters (CANtact, CANable, CANUSB, Arduino shields, reflashed ELM327). Opened listen-only; add `&mode=normal` to allow replay. `&baud=` sets the serial speed. Bit rates 10k to 1M. | all |
| `socketcand:192.168.1.20:29536/can0` | The socketcand daemon on a Linux machine, as used by Kayak. Supports replay. | all |
| `pythoncan:pcan:PCAN_USBBUS1?bitrate=500000` | Any python-can interface: `pcan`, `kvaser`, `vector`, `ixxat`, `neovi`, `gs_usb`, `virtual` and more (`&fd=1` for CAN FD). Needs the `hw` extra. | all |
| `sim:?seed=1&level=1&attack=none` | The built-in virtual vehicle (see below). Supports replay. | all |
| `file:/path/drive.log?speed=1&loop=0` | Plays a capture file into the viewer at real speed (`speed=2` doubles it, `speed=0` is as fast as possible). | all |

Setting up SocketCAN:

```bash
sudo ip link set can0 type can bitrate 500000 && sudo ip link set up can0     # a real adapter
sudo modprobe vcan && sudo ip link add vcan0 type vcan && sudo ip link set up vcan0   # a virtual bus
sudo slcand -o -s6 -t hw -S 3000000 /dev/ttyUSB0 && sudo ip link set up slcan0     # a serial adapter as SocketCAN
```

## The virtual vehicle

An ICSim-style practice target that needs no hardware, root or Linux. It broadcasts:

- engine RPM on 0x110 bytes 1-2 (big-endian, rpm x 4, the Chapter 7 encoding), speed on 0x244 bytes 3-4 (km/h x 100), door locks on 0x19B byte 2 (bit per door), turn signals on 0x188 byte 0, coolant on 0x510 byte 1 (degC + 40, the Chapter 11 message);
- checksummed messages: 0x1A0 (4-bit counter, CRC-8 SAE J1850), 0x2C4 (8-bit counter, XOR), 0x3D1 (2-bit counter, sum);
- background noise from about 25 seeded IDs with realistic periods, padding and DLC behaviour;
- a scripted diagnostic tester: OBD-II PIDs, multi-frame VIN reads, stored DTCs (P0068, U0107), UDS sessions, SecurityAccess with occasional wrong keys, ECUReset rejections and an undocumented ECU on 0x737/0x73F.

`level` raises the difficulty like ICSim: 0 is the signals alone, 1 adds noise, 2 moves the target IDs, 3 also moves the byte positions. `seed` makes it reproducible. `attack=injection|dos|fuzzy` adds labelled attack traffic (`R` normal, `T` attack). `diag=0` and `drive=0` switch off the tester and the scripted drive. The cluster obeys frames replayed onto it, so replaying a recorded unlock frame unlocks the virtual doors. `arbiter simulate --answer-key` prints where everything really is, so you can check your reverse engineering.

## File formats

| Format | Read | Write | Notes |
|---|---|---|---|
| pcapng (`.pcapng`) | yes | yes | LINKTYPE_CAN_SOCKETCAN; one interface per channel; TX direction, dataset labels and notes are stored as packet comments. Opens in Wireshark. |
| pcap (`.pcap`) | yes | yes | Microsecond and nanosecond variants, both byte orders; host-order CAN IDs written by older tools are detected. |
| candump (`.log`) | yes | yes | `-l` log files, `-L` lines, the human `[dlc]` listing and Kayak logs. |
| Vector ASC (`.asc`) | yes | yes | Classic, CAN FD and error frames. |
| CSV (`.csv`) | yes | yes | Arbiter's columns; SavvyCAN/GVRET exports; HCRL car-hacking datasets with R/T labels. |
| HCRL text logs | yes | no | `Timestamp: ... ID: ... DLC: ...` attack-free logs. |
| BLF, TRC, MF4 | yes | no | Through python-can (`hw` extra). |
