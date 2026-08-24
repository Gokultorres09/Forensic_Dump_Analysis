"""
Known-value (test PAN) search -- the core "SSF memory analysis" check.

Context: this tool runs against heap/memory dumps of switching and issuing
applications (ACS, switch, card-service, etc). When you already know the
exact PAN used to drive the test transaction that produced the dump, the
most direct way to test PCI Software Security Framework Control Objective 6
("Sensitive Data Retention") is to search the raw memory image for that
*exact* value after the transaction has completed.

Why this matters: Java `String` (and many other languages' string types)
are immutable. Once a PAN is boxed into a `String`, the JVM cannot actively
zero/wipe that memory -- the bytes sit there until garbage collection
reclaims them. A heap dump taken after the transaction is the standard way
to prove (or disprove) that this happened: if the raw PAN is still findable
in memory, sensitive data outlived its processing lifetime in an immutable
object.

IMPORTANT - clear text only: this only matches inside genuine printable
ASCII text (the same string runs `extractor.py` finds for every other
category), never a raw byte pattern anywhere in the file. A large memory
dump is mostly compressed/binary data, and a naive byte-level search across
every encoding (earlier versions of this tool also tried UTF-16BE and
EBCDIC, and later UTF-16LE) will occasionally find the PAN's byte pattern
by pure coincidence, or in isolation with no real surrounding text -
because a run of digits is, by definition, always "printable", a bare
16-digit sequence sitting alone in an otherwise binary region can satisfy a
naive printable-run check even though there's no genuine readable text
around it. Two guards close that off:

  1. ASCII only. Every confirmed genuine finding seen from this
     application's real dumps (XML `<field .../>`, JSON, bare
     `key=value` logs) has been plain ASCII - this stack doesn't log in
     UTF-16. UTF-16LE matches are dropped from this specific check because
     they were the source of large volumes of low-context "hits" that were
     technically printable but not genuine readable clear text.
  2. Minimum real context. A match only counts if the extracted string
     containing it has a meaningful amount of text beyond the bare PAN
     digits themselves (see MIN_CONTEXT_CHARS) - i.e. it's sitting next to
     a label, punctuation, or other real content, not just standing alone.
"""
from __future__ import annotations

from pathlib import Path
from typing import Iterable

from .classifier import Finding
from .extractor import ExtractedString, extract_strings

CATEGORY = "Test PAN"

# A genuine clear-text hit sits inside real content (a label, quotes, JSON/
# XML punctuation, other field data, ...) - not just the bare PAN digits
# and nothing else. Requiring a minimum amount of extra text beyond the PAN
# itself rejects isolated, context-free digit runs.
MIN_CONTEXT_CHARS = 4


def search_known_pan_in_strings(strings: Iterable[ExtractedString], pan: str, source_file: str = "") -> list[Finding]:
    """Core matching logic: look for the literal PAN (or its track-2
    ';<PAN>=' fragment) inside already-extracted printable ASCII strings,
    requiring real surrounding context. Never touches raw bytes directly,
    so every hit is guaranteed to sit inside genuine clear text."""
    pan = pan.strip()
    if not pan.isdigit() or not (12 <= len(pan) <= 19):
        raise ValueError(f"'{pan}' doesn't look like a PAN (expected 12-19 digits)")

    track2_fragment = f";{pan}="
    findings: list[Finding] = []
    seen_offsets: set[int] = set()

    for s in strings:
        if s.encoding != "ascii":
            continue  # UTF-16LE excluded - see module docstring
        if len(s.text) - len(pan) < MIN_CONTEXT_CHARS and track2_fragment not in s.text:
            continue  # bare/near-bare digit run with no real context - not genuine clear text

        # Find EVERY occurrence within this string, not just the first -
        # adjacent log lines/records with no non-printable byte between
        # them get merged into one long printable run by the extractor, so
        # a single string can genuinely contain the PAN many times over.
        track2_starts: set[int] = set()
        start = 0
        while True:
            idx2 = s.text.find(track2_fragment, start)
            if idx2 == -1:
                break
            track2_starts.add(idx2)
            abs_offset2 = s.offset + idx2
            if abs_offset2 not in seen_offsets:
                seen_offsets.add(abs_offset2)
                findings.append(_build_finding(s, abs_offset2, pan, source_file))
            start = idx2 + 1

        # Plain PAN matches, skipping any position already counted via a
        # track-2 wrapping match at (or one character before) this spot -
        # ";<PAN>=" always contains "<PAN>" one character later.
        start = 0
        while True:
            idx = s.text.find(pan, start)
            if idx == -1:
                break
            if (idx - 1) in track2_starts:
                start = idx + 1
                continue
            abs_offset = s.offset + idx
            if abs_offset not in seen_offsets:
                seen_offsets.add(abs_offset)
                findings.append(_build_finding(s, abs_offset, pan, source_file))
            start = idx + 1

    return findings


def _build_finding(s: ExtractedString, abs_offset: int, pan: str, source_file: str) -> Finding:
    return Finding(
        category=CATEGORY,
        severity="CRITICAL",
        pci_class="CHD",
        offset=abs_offset,
        matched_line=s.text,
        extracted_value=pan,
        validated=True,
        note="Supplied test PAN found in plain clear text in memory after the transaction completed.",
        source_file=source_file,
    )


def search_known_pan(path: str | Path, pan: str, source_file: str = "", min_len: int = 6) -> list[Finding]:
    """Convenience wrapper: extract printable strings from `path` and search
    them for `pan`. Prefer `search_known_pan_in_strings` when you've already
    extracted strings for this file (e.g. also running `classify()` on it)
    to avoid scanning the file twice."""
    strings = list(extract_strings(path, min_len=min_len))
    return search_known_pan_in_strings(strings, pan, source_file=source_file)
