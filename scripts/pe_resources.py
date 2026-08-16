#!/usr/bin/env python3
"""Inventory PE resources without extracting proprietary content."""

from __future__ import annotations

import argparse
from pathlib import Path

import pefile


RESOURCE_TYPES = {
    1: "CURSOR",
    2: "BITMAP",
    3: "ICON",
    4: "MENU",
    5: "DIALOG",
    6: "STRING",
    10: "RCDATA",
    14: "GROUP_ICON",
    16: "VERSION",
    23: "HTML",
    24: "MANIFEST",
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path, help="Path to a local PE file")
    return parser.parse_args()


def label(entry: object) -> str:
    name = getattr(entry, "name", None)
    if name is not None:
        return str(name)
    identifier = getattr(entry, "id", None)
    return RESOURCE_TYPES.get(identifier, str(identifier))


def walk(pe: pefile.PE, entries: list[object], path: tuple[str, ...] = ()) -> None:
    for entry in entries:
        current = path + (label(entry),)
        directory = getattr(entry, "directory", None)
        if directory is not None:
            walk(pe, directory.entries, current)
            continue
        data = entry.data.struct
        print(f"{'/'.join(current)} size={data.Size} language={getattr(entry, 'id', 'unknown')}")


def main() -> None:
    args = parse_args()
    pe = pefile.PE(str(args.sample.resolve()), fast_load=False)
    resources = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    if resources is None:
        print("No resources")
        return
    walk(pe, resources.entries)


if __name__ == "__main__":
    main()
