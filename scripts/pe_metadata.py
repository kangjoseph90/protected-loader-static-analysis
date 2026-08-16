#!/usr/bin/env python3
"""Print static PE metadata without executing the input."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import pefile


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Path to a local PE file")
    parser.add_argument("--json", action="store_true", help="Emit JSON")
    return parser.parse_args()


def collect(path: Path) -> dict[str, object]:
    pe = pefile.PE(str(path), fast_load=False)
    optional = pe.OPTIONAL_HEADER
    security = optional.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]
    ]
    clr = optional.DATA_DIRECTORY[
        pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR"]
    ]
    sections = []
    for section in pe.sections:
        sections.append(
            {
                "name": section.Name.rstrip(b"\x00").decode(errors="replace"),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": round(section.get_entropy(), 3),
                "readable": bool(section.IMAGE_SCN_MEM_READ),
                "writable": bool(section.IMAGE_SCN_MEM_WRITE),
                "executable": bool(section.IMAGE_SCN_MEM_EXECUTE),
            }
        )
    return {
        "file": path.name,
        "machine": hex(pe.FILE_HEADER.Machine),
        "format": "PE32+" if optional.Magic == 0x20B else "PE32",
        "subsystem": optional.Subsystem,
        "section_count": pe.FILE_HEADER.NumberOfSections,
        "image_size": optional.SizeOfImage,
        "aslr": bool(optional.DllCharacteristics & 0x40),
        "dep": bool(optional.DllCharacteristics & 0x100),
        "cfg": bool(optional.DllCharacteristics & 0x4000),
        "dotnet": bool(clr.VirtualAddress and clr.Size),
        "signed": bool(security.VirtualAddress and security.Size),
        "overlay_size": max(
            0,
            path.stat().st_size - (pe.get_overlay_data_start_offset() or path.stat().st_size),
        ),
        "sections": sections,
    }


def main() -> None:
    args = parse_args()
    result = collect(args.sample.resolve())
    if args.json:
        print(json.dumps(result, indent=2))
        return
    for key, value in result.items():
        if key != "sections":
            print(f"{key}: {value}")
    print("sections:")
    for section in result["sections"]:
        print(f"  {section}")


if __name__ == "__main__":
    main()
