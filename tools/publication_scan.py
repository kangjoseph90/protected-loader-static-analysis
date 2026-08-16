#!/usr/bin/env python3
"""Offline text and filename audit for a prepared public-release directory."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys


BLOCKED_SUFFIXES = {
    ".exe", ".dll", ".sys", ".drv", ".com", ".scr",
    ".bin", ".dmp", ".dump", ".mem", ".gpr", ".rep",
    ".pyc", ".key", ".pem", ".pfx", ".p12",
}

PATTERNS = {
    "windows_absolute_path": re.compile(r"[A-Za-z]:\\[^\r\n]+"),
    "unix_user_path": re.compile(r"/(?:home|Users)/[^/\s]+/"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"(?<!\d)(?:\d{1,3}\.){3}\d{1,3}(?!\d)"),
    "long_hex": re.compile(r"(?i)(?<![0-9a-f])[0-9a-f]{32,}(?![0-9a-f])"),
    "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    "credential_assignment": re.compile(
        r"(?i)\b(?:password|passwd|api[_-]?key|auth[_-]?token|access[_-]?token|cookie)\b\s*[:=]\s*['\"][^'\"]+"
    ),
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--deny-term", action="append", default=[], help="Case-insensitive literal term to reject")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    root = args.root.resolve()
    findings: list[str] = []
    for path in sorted(root.rglob("*")):
        if ".git" in path.parts or not path.is_file():
            continue
        relative = path.relative_to(root)
        if path.suffix.lower() in BLOCKED_SUFFIXES:
            findings.append(f"blocked_suffix: {relative}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            findings.append(f"non_text_file: {relative}")
            continue
        for label, pattern in PATTERNS.items():
            for match in pattern.finditer(text):
                line = text.count("\n", 0, match.start()) + 1
                findings.append(f"{label}: {relative}:{line}")
        lowered = text.casefold()
        for term in args.deny_term:
            if term.casefold() in lowered:
                findings.append(f"deny_term: {relative}: {term!r}")

    if findings:
        print("\n".join(findings))
        raise SystemExit(1)
    print(f"PASS: no blocked content found under {root}")


if __name__ == "__main__":
    main()
