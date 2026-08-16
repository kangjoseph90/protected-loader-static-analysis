#!/usr/bin/env python3
"""Find RIP-relative indirect references to imported functions in x64 PE code."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct

import pefile


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Path to a local x64 PE file")
    parser.add_argument("--name", action="append", default=[], help="Only report this import name; repeatable")
    parser.add_argument("--output", type=Path, help="Optional JSON output path")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    pe = pefile.PE(str(args.sample.resolve()), fast_load=False)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise SystemExit("This helper currently supports PE32+ images only")

    imports: dict[int, str] = {}
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        for item in entry.imports:
            if item.name:
                imports[item.address] = item.name.decode(errors="replace")

    filters = set(args.name)
    results: dict[str, list[str]] = {}
    pattern = re.compile(rb"\xff[\x15\x25]")
    base = pe.OPTIONAL_HEADER.ImageBase
    for section in pe.sections:
        if not section.IMAGE_SCN_MEM_EXECUTE:
            continue
        data = section.get_data()
        section_va = base + section.VirtualAddress
        for match in pattern.finditer(data):
            offset = match.start()
            if offset + 6 > len(data):
                continue
            displacement = struct.unpack_from("<i", data, offset + 2)[0]
            site = section_va + offset
            target = site + 6 + displacement
            name = imports.get(target)
            if name is None or (filters and name not in filters):
                continue
            results.setdefault(name, []).append(hex(site - base))

    print(json.dumps(results, indent=2))
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
