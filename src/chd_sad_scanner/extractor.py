"""
Byte-level string extraction, independent of the OS `strings` binary so the
tool behaves the same on Windows/macOS/Linux.

Works on ANY binary artefact: .hprof heap dumps, raw process memory dumps
(.bin/.dmp), core dumps, log files, etc. We don't parse the HPROF record
structure on purpose -- CHD/SAD usually leaks as plain Java String/char[]
instances or as request/response JSON blobs sitting in buffers, and a raw
byte scan finds those reliably regardless of exact heap layout.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

# ASCII printable run, minimum length 6 (same default as GNU `strings -n 6`)
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{6,}")

# UTF-16LE printable run: printable-byte, 0x00, repeated. Java compact strings
# with non-Latin1 content, and many Windows-origin buffers, are UTF-16LE.
_UTF16LE_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){6,}")

CHUNK_SIZE = 64 * 1024 * 1024  # 64MB streaming window
OVERLAP = 4096  # avoid missing matches that straddle a chunk boundary


@dataclass
class ExtractedString:
    offset: int
    text: str
    encoding: str  # "ascii" | "utf16le"


def _iter_chunks(path: Path) -> Iterator[tuple[int, bytes]]:
    size = path.stat().st_size
    with open(path, "rb") as f:
        pos = 0
        while pos < size:
            f.seek(pos)
            data = f.read(CHUNK_SIZE)
            if not data:
                break
            yield pos, data
            if len(data) < CHUNK_SIZE:
                break
            pos += CHUNK_SIZE - OVERLAP


def extract_strings(path: str | Path, min_len: int = 6, include_utf16: bool = True) -> Iterator[ExtractedString]:
    """
    Stream a (potentially very large) file and yield printable strings with
    their byte offset. Safe for multi-GB heap dumps because it never loads
    the whole file into memory at once.
    """
    path = Path(path)
    pattern_ascii = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
    seen_offsets = set()

    for base_offset, data in _iter_chunks(path):
        for m in pattern_ascii.finditer(data):
            off = base_offset + m.start()
            if off in seen_offsets:
                continue
            seen_offsets.add(off)
            yield ExtractedString(offset=off, text=m.group().decode("ascii", "replace"), encoding="ascii")

        if include_utf16:
            for m in _UTF16LE_RUN.finditer(data):
                off = base_offset + m.start()
                if off in seen_offsets:
                    continue
                seen_offsets.add(off)
                raw = m.group()
                try:
                    text = raw.decode("utf-16le", "replace")
                except Exception:
                    continue
                if len(text) >= min_len:
                    yield ExtractedString(offset=off, text=text, encoding="utf16le")
