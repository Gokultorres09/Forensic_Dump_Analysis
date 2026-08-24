"""
ISO 8583 Data Element (DE) reference table.

This is the standard ISO 8583:1987/1993 field numbering used by every card
switch/issuer/acquirer implementation (jPOS, ISO8583.io, proprietary
switches like the one these dumps come from). It's public specification
data, not sensitive itself -- it's what we use to explain WHY a given DE
number matters when it shows up near cardholder data in a heap dump, and
to generate the DE-aware search keywords in config/patterns.json.

Field numbers/names follow the common base ISO 8583 field set. Some
processors repurpose the "reserved private" ranges (48, 62-63) for
CVV2/service-code-like data -- flagged as CHD/SAD-relevant here because in
practice they often carry exactly that.
"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DataElement:
    number: int
    name: str
    pci_class: str  # CHD | SAD | KEY | STRUCTURE
    severity: str  # CRITICAL | HIGH | MEDIUM | INFO


DATA_ELEMENTS: dict[int, DataElement] = {
    1: DataElement(1, "Bitmap Indicator (secondary bitmap present)", "STRUCTURE", "INFO"),
    2: DataElement(2, "Primary Account Number (PAN)", "CHD", "CRITICAL"),
    3: DataElement(3, "Processing Code", "STRUCTURE", "INFO"),
    4: DataElement(4, "Amount, Transaction", "STRUCTURE", "INFO"),
    7: DataElement(7, "Transmission Date & Time", "STRUCTURE", "INFO"),
    11: DataElement(11, "System Trace Audit Number (STAN)", "STRUCTURE", "INFO"),
    12: DataElement(12, "Time, Local Transaction", "STRUCTURE", "INFO"),
    13: DataElement(13, "Date, Local Transaction", "STRUCTURE", "INFO"),
    14: DataElement(14, "Expiration Date (PAN expiry)", "CHD", "MEDIUM"),
    18: DataElement(18, "Merchant Type", "STRUCTURE", "INFO"),
    22: DataElement(22, "POS Entry Mode", "CHD", "MEDIUM"),
    23: DataElement(23, "Card Sequence Number", "CHD", "MEDIUM"),
    25: DataElement(25, "POS Condition Code", "STRUCTURE", "INFO"),
    32: DataElement(32, "Acquiring Institution ID", "STRUCTURE", "INFO"),
    35: DataElement(35, "Track 2 Data", "SAD", "CRITICAL"),
    36: DataElement(36, "Track 3 Data", "SAD", "CRITICAL"),
    37: DataElement(37, "Retrieval Reference Number", "STRUCTURE", "INFO"),
    38: DataElement(38, "Authorization ID Response", "STRUCTURE", "INFO"),
    39: DataElement(39, "Response Code", "STRUCTURE", "INFO"),
    41: DataElement(41, "Terminal ID (Card Acceptor Terminal ID)", "STRUCTURE", "INFO"),
    42: DataElement(42, "Merchant ID (Card Acceptor ID)", "STRUCTURE", "INFO"),
    43: DataElement(43, "Card Acceptor Name/Location", "STRUCTURE", "INFO"),
    45: DataElement(45, "Track 1 Data", "SAD", "CRITICAL"),
    48: DataElement(48, "Additional Data - Private (often service code / extra CHD)", "CHD", "HIGH"),
    49: DataElement(49, "Currency Code, Transaction", "STRUCTURE", "INFO"),
    52: DataElement(52, "PIN Data (PIN Block)", "SAD", "CRITICAL"),
    53: DataElement(53, "Security Related Control Information (key indices: ZPK/TPK/ZMK)", "KEY", "HIGH"),
    54: DataElement(54, "Additional Amounts", "STRUCTURE", "INFO"),
    55: DataElement(55, "ICC Data - EMV chip (tags can include cardholder/track-equivalent data)", "SAD", "HIGH"),
    62: DataElement(62, "Reserved Private (processor-specific, sometimes CVV2)", "SAD", "HIGH"),
    63: DataElement(63, "Reserved Private (processor-specific)", "STRUCTURE", "INFO"),
    64: DataElement(64, "Message Authentication Code (MAC)", "KEY", "INFO"),
    128: DataElement(128, "Message Authentication Code (MAC), secondary bitmap", "KEY", "INFO"),
}

# Common MTI (Message Type Indicator) values worth recognising in evidence,
# purely for report readability - not used as a detection signal by itself
# (see config/patterns.json "ISO 8583 Message Structure" category).
MTI_MEANINGS: dict[str, str] = {
    "0100": "Authorization Request",
    "0110": "Authorization Response",
    "0120": "Authorization Advice",
    "0200": "Financial Transaction Request",
    "0210": "Financial Transaction Response",
    "0220": "Financial Transaction Advice",
    "0400": "Reversal Request",
    "0410": "Reversal Response",
    "0420": "Reversal Advice",
    "0800": "Network Management Request",
    "0810": "Network Management Response",
}


def describe_de(number: int) -> str:
    de = DATA_ELEMENTS.get(number)
    if not de:
        return f"DE{number}"
    return f"DE{number} - {de.name}"


def describe_mti(mti: str) -> str:
    return MTI_MEANINGS.get(mti, "")
