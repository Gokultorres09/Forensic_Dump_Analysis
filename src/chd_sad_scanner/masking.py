"""
Display-time masking of PCI data. Applied to the TEXT SHOWN in the report,
never to the analysis itself (detection always runs on the full value).

Default = masked, matching PCI DSS Requirement 3.3 (PAN must be masked when
displayed, with a documented business need for anyone who sees the full PAN).
The CLI's --unmask flag exists for authorised internal remediation use only
(mirrors how the sample Sarvatra report shows full test values) and must
never be used on a report that leaves a controlled/internal channel.
"""
from __future__ import annotations

import re

PAN_RE = re.compile(r"(?<!\d)\d{12,19}(?!\d)")


def mask_pan(value: str) -> str:
    if len(value) <= 10:
        return value[:2] + "X" * (len(value) - 2)
    return value[:6] + "X" * (len(value) - 10) + value[-4:]


def mask_text(text: str) -> str:
    """Mask any 12-19 digit run in a body of text (used for whole matched lines)."""
    return PAN_RE.sub(lambda m: mask_pan(m.group()), text)


def redact(value: str, label: str = "SAD") -> str:
    """Full redaction for values that must NEVER be displayed even masked
    (CVV, PIN, PIN block, full track data) per PCI DSS Requirement 3.2."""
    return f"[REDACTED-{label}: {len(value)} chars present]"


def apply_policy(pci_class_or_category: str, value: str | None, unmask: bool) -> str | None:
    """
    `pci_class_or_category` accepts either a Finding.pci_class value
    ("SAD"/"CHD"/"KEY"/"STRUCTURE"/"CONTROL" - preferred, robust to category
    renames) or a raw category name containing "(SAD)" for backwards
    compatibility with older findings.json files.
    """
    if value is None:
        return None
    is_sad = pci_class_or_category == "SAD" or "(SAD)" in pci_class_or_category
    if is_sad:
        # SAD is redacted regardless of --unmask; PCI DSS forbids storing/
        # displaying it post-authorisation even when "found" for remediation.
        return redact(value, label="SAD")
    if unmask:
        return value
    return mask_pan(value) if value.isdigit() else value
