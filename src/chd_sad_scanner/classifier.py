"""
Turns raw extracted strings into categorised CHD/SAD findings.

High-precision mode: a finding is only created when a category's regex
actually MATCHES AND CAPTURES A VALUE. A bare keyword occurring somewhere
in a string (a getter name, a class name, a log message template with no
data in it) is never enough by itself - see config/patterns.json's
top-level comment for why, and README "Why the report only shows a
handful of findings" for the noise numbers that motivated this.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from .extractor import ExtractedString
from .luhn import luhn_ok
from .iso8583 import describe_de

DEFAULT_PATTERNS_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "patterns.json"


@dataclass
class Finding:
    category: str
    severity: str
    pci_class: str
    offset: int
    matched_line: str
    extracted_value: str | None = None
    validated: bool = False
    note: str = ""
    id: str = ""
    source_file: str = ""
    status: str = "unreviewed"  # unreviewed | true_finding | false_positive
    evidence_image: str | None = None

    def to_dict(self) -> dict:
        return dict(
            id=self.id, source_file=self.source_file, category=self.category,
            severity=self.severity, pci_class=self.pci_class, offset=self.offset,
            matched_line=self.matched_line, extracted_value=self.extracted_value,
            validated=self.validated, note=self.note, status=self.status,
            evidence_image=self.evidence_image,
        )

    @staticmethod
    def from_dict(d: dict) -> "Finding":
        return Finding(
            id=d.get("id", ""), source_file=d.get("source_file", ""),
            category=d["category"], severity=d["severity"], pci_class=d["pci_class"],
            offset=d["offset"], matched_line=d["matched_line"],
            extracted_value=d.get("extracted_value"), validated=d.get("validated", False),
            note=d.get("note", ""), status=d.get("status", "unreviewed"),
            evidence_image=d.get("evidence_image"),
        )


@dataclass
class CategoryRule:
    name: str
    severity: str
    pci_class: str
    patterns: list[re.Pattern]  # each MUST have a capturing group - the value
    validate: str
    exclude_re: re.Pattern | None = None
    note: str = ""


def load_rules(patterns_path: str | Path = DEFAULT_PATTERNS_PATH) -> list[CategoryRule]:
    with open(patterns_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    rules = []
    for name, cfg in raw["categories"].items():
        exclude_list = cfg.get("exclude") or []
        compiled = [re.compile(p, re.IGNORECASE) for p in cfg["patterns"]]
        rules.append(
            CategoryRule(
                name=name,
                severity=cfg.get("severity", "INFO"),
                pci_class=cfg.get("pci_class", "OTHER"),
                patterns=compiled,
                validate=cfg.get("validate", "none"),
                exclude_re=re.compile("|".join(exclude_list), re.IGNORECASE) if exclude_list else None,
                note=cfg.get("note", ""),
            )
        )
    return rules


_DE_NUM_RE = re.compile(r"\bDE\s?(\d{1,3})\b", re.IGNORECASE)

# A value that's already masked/redacted is evidence a control is WORKING,
# not an exposure - it must never be reported as a finding. Catches runs of
# filler characters (XXXX / **** / ....), our own [REDACTED-...] placeholder,
# and masked-PAN shapes (leading/trailing digits around a run of X's).
_MASK_RUN_RE = re.compile(r"[Xx\*]{2,}")
_REDACTED_PLACEHOLDER_RE = re.compile(r"\[REDACTED", re.IGNORECASE)
_MASKED_PAN_SHAPE_RE = re.compile(r"^\d{4,8}[Xx\*]{4,}\d{2,6}$")


def _looks_masked(value: str) -> bool:
    if not value:
        return False
    if _REDACTED_PLACEHOLDER_RE.search(value):
        return True
    if _MASKED_PAN_SHAPE_RE.match(value):
        return True
    if _MASK_RUN_RE.search(value):
        return True
    return False


def _enrich_de_note(base_note: str, matched_text: str) -> str:
    """If the matched text references an ISO 8583 DE number (DE2, DE52, ...),
    append it in parentheses so the note stays a single compact line, e.g.
    '... (DE52 - PIN Data (PIN Block))' instead of a separate sentence."""
    extras = [describe_de(int(m.group(1))) for m in _DE_NUM_RE.finditer(matched_text)]
    if not extras:
        return base_note
    extra_text = "; ".join(dict.fromkeys(extras))
    return f"{base_note} ({extra_text})" if base_note else f"({extra_text})"


def classify(strings: Iterable[ExtractedString], rules: list[CategoryRule] | None = None, source_file: str = "") -> list[Finding]:
    if rules is None:
        rules = load_rules()

    findings: list[Finding] = []
    for s in strings:
        for rule in rules:
            if rule.exclude_re and rule.exclude_re.search(s.text):
                continue

            # finditer() (not search()) across every alternative pattern -
            # a single extracted string can legitimately contain several
            # occurrences of the SAME field (e.g. adjacent decoded ISO 8583
            # log lines with no blank line between them get merged into one
            # printable run by the extractor). Using only the first match
            # per rule silently dropped every occurrence after the first.
            seen_spans: set[tuple[int, int]] = set()
            for pattern in rule.patterns:
                for match in pattern.finditer(s.text):
                    # First capturing group is the value. Patterns without
                    # an explicit group (shouldn't happen per
                    # patterns.json, but be defensive) fall back to the
                    # whole match.
                    try:
                        value = match.group(1)
                        value_span = match.span(1)
                    except IndexError:
                        value = match.group(0)
                        value_span = match.span(0)
                    if value is None:
                        value = match.group(0)
                        value_span = match.span(0)

                    if value_span in seen_spans:
                        continue  # same occurrence already matched by an earlier pattern
                    seen_spans.add(value_span)

                    if _looks_masked(value):
                        # Already masked/redacted at the source (XXXX.../
                        # ****.../our own [REDACTED-...] placeholder) -
                        # that's evidence a masking control is working, not
                        # an exposure. Never report it.
                        continue

                    validated = False
                    if rule.validate == "luhn":
                        validated = luhn_ok(value)
                        if not validated:
                            # Looked right (label + digit run) but failed
                            # the checksum - almost certainly a false
                            # positive (timestamp, GUID fragment, amount).
                            continue

                    note = _enrich_de_note(rule.note, s.text)
                    char_offset = value_span[0]
                    byte_offset = s.offset + (char_offset * 2 if s.encoding == "utf16le" else char_offset)

                    findings.append(
                        Finding(
                            category=rule.name,
                            severity=rule.severity,
                            pci_class=rule.pci_class,
                            offset=byte_offset,
                            matched_line=s.text,
                            extracted_value=value,
                            validated=validated,
                            note=note,
                            source_file=source_file,
                        )
                    )
            # Deliberately not stopping after the first category match here.
            # A single extracted string is very often a whole decoded ISO
            # 8583 message or JSON blob containing several distinct fields
            # at once (PAN + Track 2 + PIN block all in one log line) - each
            # is a separate, real finding and all of them must be reported.
    return findings


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Collapse true exact duplicates - same category, offset and value -
    which happens when the extractor's overlapping-chunk scan re-extracts
    the same occurrence twice. Keyed on (category, offset, value) rather
    than just the matched text, because one extracted string can now
    legitimately hold several distinct findings (different offsets/values,
    identical surrounding matched_line) - e.g. a merged block of adjacent
    log lines each containing a different DE. Also collapses near-duplicates
    within the same category+source+value where one finding's text is fully
    contained in another's - this happens when the extractor's
    overlapping-chunk scan captures two slightly different slices of the
    same underlying log block (e.g. offsets 11 bytes apart both containing
    the same 'PAN: ...' line, one starting a bit earlier than the other).
    Only the longest (most complete context) is kept."""
    seen = set()
    exact = []
    for f in findings:
        key = (f.category, f.offset, f.extracted_value)
        if key in seen:
            continue
        seen.add(key)
        exact.append(f)

    by_group: dict[tuple, list[Finding]] = {}
    for f in exact:
        by_group.setdefault((f.category, f.source_file, f.extracted_value), []).append(f)

    out = []
    for group in by_group.values():
        group.sort(key=lambda f: len(f.matched_line), reverse=True)
        kept: list[Finding] = []
        for f in group:
            is_near_dup = False
            for longer in kept:
                if f.matched_line == longer.matched_line:
                    # Identical text at a genuinely different offset is NOT
                    # a duplicate - it's a distinct occurrence sitting
                    # elsewhere inside the same shared/merged extracted
                    # string (e.g. the same value appearing on two adjacent,
                    # unseparated log lines that got merged into one
                    # printable run). True exact re-extraction duplicates
                    # (same offset AND value) were already removed above.
                    continue
                if f.matched_line in longer.matched_line:
                    # A strictly shorter text fully contained in a longer
                    # one - the real chunk-boundary artifact this guards
                    # against: one extraction was truncated/started later
                    # than the other for the SAME occurrence. Keep only the
                    # more complete (longer) version.
                    is_near_dup = True
                    break
            if is_near_dup:
                continue
            kept.append(f)
        out.extend(kept)
    return out


def summarize(findings: list[Finding]) -> dict:
    summary: dict[str, int] = {}
    for f in findings:
        summary[f.category] = summary.get(f.category, 0) + 1
    return summary
