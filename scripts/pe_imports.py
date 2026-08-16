#!/usr/bin/env python3
"""List PE imports, exports, and TLS callbacks without executing the input."""

from __future__ import annotations

import argparse
from pathlib import Path
import struct

import pefile


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Path to a local PE file")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    pe = pefile.PE(str(args.sample.resolve()), fast_load=False)

    print("IMPORTS")
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode(errors="replace")
        print(f"[{dll}]")
        for item in entry.imports:
            name = item.name.decode(errors="replace") if item.name else f"ordinal_{item.ordinal}"
            print(f"  {name}")

    print("\nEXPORTS")
    exports = getattr(getattr(pe, "DIRECTORY_ENTRY_EXPORT", None), "symbols", [])
    if not exports:
        print("  (none)")
    for item in exports:
        name = item.name.decode(errors="replace") if item.name else "(ordinal only)"
        print(f"  {item.ordinal}: {name}")

    print("\nTLS CALLBACKS")
    tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
    if tls is None or not tls.struct.AddressOfCallBacks:
        print("  (none)")
        return
    pointer_size = 8 if pe.OPTIONAL_HEADER.Magic == 0x20B else 4
    fmt = "<Q" if pointer_size == 8 else "<I"
    base = pe.OPTIONAL_HEADER.ImageBase
    data = pe.get_data(tls.struct.AddressOfCallBacks - base, pointer_size * 64)
    for index in range(0, len(data), pointer_size):
        callback = struct.unpack_from(fmt, data, index)[0]
        if callback == 0:
            break
        print(f"  callback_{index // pointer_size}: RVA {callback - base:#x}")


if __name__ == "__main__":
    main()
