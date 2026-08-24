"""
Persists findings to a single JSON file between the three pipeline stages:

    scan  -> writes findings.json (status = "unreviewed" for everything)
    review -> reads/updates findings.json in place (status = true_finding / false_positive)
    report -> reads findings.json, uses only status == "true_finding"

Keeping it as one flat JSON file (not a database) is deliberate: it's easy
to inspect/diff/edit by hand, easy to keep OUT of git (.gitignore already
excludes it), and needs no extra dependency.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .classifier import Finding


def assign_ids(findings: list[Finding]) -> None:
    """Stable, content-derived IDs so re-running `scan` on the same file
    produces the same IDs (review decisions can be preserved across rescans
    if you merge old + new findings.json by ID)."""
    for f in findings:
        basis = f"{f.source_file}|{f.category}|{f.offset}|{f.matched_line}"
        f.id = hashlib.sha1(basis.encode("utf-8", "replace")).hexdigest()[:12]


def save(findings: list[Finding], path: str | Path) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump([finding.to_dict() for finding in findings], f, indent=2)


def load(path: str | Path) -> list[Finding]:
    path = Path(path)
    with open(path, "r", encoding="utf-8") as f:
        raw = json.load(f)
    return [Finding.from_dict(d) for d in raw]


def merge_preserving_review(new_findings: list[Finding], existing_path: str | Path) -> list[Finding]:
    """When re-scanning, keep prior true/false-positive decisions for
    findings whose ID (source+category+offset+text) is unchanged."""
    existing_path = Path(existing_path)
    if not existing_path.exists():
        return new_findings
    old_by_id = {f.id: f for f in load(existing_path)}
    for f in new_findings:
        old = old_by_id.get(f.id)
        if old:
            f.status = old.status
            f.evidence_image = old.evidence_image
    return new_findings
