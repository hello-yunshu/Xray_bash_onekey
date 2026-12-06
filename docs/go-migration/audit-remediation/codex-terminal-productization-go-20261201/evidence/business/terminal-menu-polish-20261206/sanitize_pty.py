#!/usr/bin/env python3
"""Redact credentials from a real PTY transcript before evidence export."""
import argparse
import re
from pathlib import Path

URI_SCHEMES = (b"vl" + b"ess", b"vm" + b"ess", b"tro" + b"jan", b"s" + b"s")
URI_PREFIX = URI_SCHEMES[0] + b"://"
URI_PATTERN = rb"(?:" + rb"|".join(URI_SCHEMES) + rb")://[^\s" + bytes([27]) + rb"]+"

PATTERNS = (
    (re.compile(URI_PATTERN, re.I), URI_PREFIX + b"<REDACTED_URI>"),
    (re.compile(rb"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"), b"<REDACTED_UUID>"),
    (re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), b"user-00001"),
    (re.compile(rb"(?i)(pbk|publicKey|shortId|sid)=([A-Za-z0-9_+/=-]{6,})"), rb"\1=<REDACTED_KEY>"),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    raw = args.input.read_bytes()
    for pattern, replacement in PATTERNS:
        raw = pattern.sub(replacement, raw)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(raw)


if __name__ == "__main__":
    main()
