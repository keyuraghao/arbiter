"""Fail unless a Windows executable embeds Arbiter's icon (not PyInstaller's generic one).

    python packaging/check_icon.py dist/arbiter/arbiter-gui.exe packaging/arbiter.ico

Every image in the .ico must appear byte for byte among the executable's RT_ICON resources. Needs pefile, which
PyInstaller installs on Windows.
"""

from __future__ import annotations

import struct
import sys
from pathlib import Path


def ico_images(path: Path) -> list[bytes]:
    data = path.read_bytes()
    _reserved, _kind, count = struct.unpack_from("<HHH", data, 0)
    images = []
    for k in range(count):
        size, offset = struct.unpack_from("<II", data, 6 + 16 * k + 8)
        images.append(data[offset : offset + size])
    return images


def exe_icons(path: Path) -> set[bytes]:
    import pefile

    pe = pefile.PE(str(path))
    found: set[bytes] = set()
    resources = pe.DIRECTORY_ENTRY_RESOURCE.entries if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE") else []
    for kind in resources:
        if kind.id != pefile.RESOURCE_TYPE["RT_ICON"]:
            continue
        for name in kind.directory.entries:
            for lang in name.directory.entries:
                d = lang.data.struct
                found.add(pe.get_data(d.OffsetToData, d.Size))
    return found


def main() -> int:
    exe, ico = Path(sys.argv[1]), Path(sys.argv[2])
    want = ico_images(ico)
    have = exe_icons(exe)
    missing = [i for i in want if i not in have]
    if missing:
        print(f"{exe.name}: {len(missing)} of {len(want)} icon images missing, the build did not embed {ico.name}")
        return 1
    print(f"{exe.name}: embeds all {len(want)} images of {ico.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
