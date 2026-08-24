"""Luhn checksum helper used to reduce false positives on PAN-like digit runs."""


def luhn_ok(number: str) -> bool:
    """Return True if `number` (a string of digits) passes the Luhn check."""
    if not number.isdigit() or len(number) < 12:
        return False
    digits = [int(d) for d in number]
    odd = digits[-1::-2]
    even = digits[-2::-2]
    total = sum(odd)
    for d in even:
        total += sum(divmod(d * 2, 10))
    return total % 10 == 0


# Common BIN/IIN prefixes for major schemes + RuPay (India) - used to raise/lower
# confidence, NOT to hard filter (issuers add new ranges constantly).
KNOWN_SCHEME_PREFIXES = {
    "visa": ("4",),
    "mastercard": ("51", "52", "53", "54", "55", "2221", "2720"),
    "amex": ("34", "37"),
    "rupay": ("60", "65", "81", "82", "508"),
    "diners": ("300", "301", "302", "303", "304", "305", "36", "38"),
    "discover": ("6011", "65"),
    "maestro": ("50", "56", "57", "58", "6"),
}


def guess_scheme(pan: str) -> str:
    for scheme, prefixes in KNOWN_SCHEME_PREFIXES.items():
        for p in prefixes:
            if pan.startswith(p):
                return scheme
    return "unknown"
