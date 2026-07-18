"""Validators. A pattern proposes; a checksum disposes.

This module is the single biggest precision lever in the system. `\\b\\d{16}\\b`
matches ~10x more strings than are actually credit cards; Luhn rejects 90% of them.
The 8-digit DIN pattern in this corpus scores 50% precision on its own; the phone
validator is what removes the eight false positives.
"""

from __future__ import annotations

import re

try:
    import phonenumbers

    HAVE_PHONENUMBERS = True
except ImportError:  # graceful degradation, reported in the run banner
    HAVE_PHONENUMBERS = False


# ------------------------------------------------------------------- checksums

def luhn(digits: str) -> bool:
    """Mod-10 checksum used by all major card networks."""
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) < 12:
        return False
    total, parity = 0, len(d) % 2
    for i, n in enumerate(d):
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# Verhoeff tables (UIDAI mandates this for Aadhaar; it catches all single-digit
# and adjacent-transposition errors, which Luhn does not).
_VD = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VP = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff(digits: str) -> bool:
    d = [int(c) for c in digits if c.isdigit()]
    if len(d) != 12:
        return False
    c = 0
    for i, n in enumerate(reversed(d)):
        c = _VD[c][_VP[i % 8][n]]
    return c == 0


def verhoeff_checksum(first11: str) -> str:
    """Generate the 12th digit, so synthetic Aadhaars are structurally valid."""
    c = 0
    for i, n in enumerate(reversed([int(x) for x in first11] + [0])):
        c = _VD[c][_VP[i % 8][n]]
    return str(_VD[c].index(0))


def luhn_checkdigit(prefix: str) -> str:
    for d in "0123456789":
        if luhn(prefix + d):
            return d
    return "0"


# ------------------------------------------------------------ structural rules

def valid_ssn(s: str) -> bool:
    """SSA structural rules. Kills ~1.5% of random NNN-NN-NNNN strings."""
    m = re.fullmatch(r"(\d{3})-?(\d{2})-?(\d{4})", s.strip())
    if not m:
        return False
    area, grp, ser = m.group(1), m.group(2), m.group(3)
    if area in ("000", "666") or area[0] == "9":
        return False
    return grp != "00" and ser != "0000"


_CARD_IIN = (
    ("4", "visa"), ("34", "amex"), ("37", "amex"), ("300", "diners"),
    ("36", "diners"), ("6011", "discover"), ("65", "discover"), ("35", "jcb"),
    ("2221", "mastercard"), ("51", "mastercard"), ("52", "mastercard"),
    ("53", "mastercard"), ("54", "mastercard"), ("55", "mastercard"),
    ("60", "rupay"), ("6521", "rupay"), ("6522", "rupay"),
)


def card_network(digits: str) -> str | None:
    d = "".join(c for c in digits if c.isdigit())
    for pref, net in sorted(_CARD_IIN, key=lambda x: -len(x[0])):
        if d.startswith(pref):
            return net
    return None


def valid_card(s: str) -> bool:
    d = "".join(c for c in s if c.isdigit())
    return 13 <= len(d) <= 19 and luhn(d) and card_network(d) is not None


def valid_ipv4(s: str) -> tuple[bool, str]:
    """Returns (valid, scope). Scope distinguishes routable from documentation ranges."""
    parts = s.split(".")
    if len(parts) != 4:
        return False, ""
    try:
        o = [int(p) for p in parts]
    except ValueError:
        return False, ""
    if any(not (0 <= x <= 255) for x in o) or any(
        len(p) > 1 and p[0] == "0" for p in parts
    ):
        return False, ""
    if o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31) or (o[0] == 192 and o[1] == 168):
        return True, "private"
    if o[0] == 127:
        return True, "loopback"
    if (o[0], o[1], o[2]) in {(192, 0, 2), (198, 51, 100), (203, 0, 113)}:
        return True, "documentation"
    return True, "public"


_PAN_HOLDER = set("ABCFGHLJPTKE")


def valid_pan(s: str) -> bool:
    s = s.strip().upper()
    if not re.fullmatch(r"[A-Z]{5}\d{4}[A-Z]", s):
        return False
    return s[3] in _PAN_HOLDER


# CIN characters 3-4 are the *Registrar of Companies* code, not the state code.
# The issuer here is U28129PN1979PLC141032 -- "PN" is the Pune RoC, which is absent
# from every ISO state-code list. Constraining this field caused a false negative on
# the document's own corporate identity number. The company-class field (chars
# 12-14) is both better-defined and more discriminating, so validation moved there.
_COMPANY_CLASS = {
    "PLC", "PTC", "OPC", "FLC", "FTC", "GAP", "GAT", "GOI", "NPL", "SGC",
    "ULL", "ULT", "SAP", "ULC",
}


def valid_cin(s: str) -> bool:
    s = s.strip().upper()
    m = re.fullmatch(r"([UL])(\d{5})([A-Z]{2})(\d{4})([A-Z]{3})(\d{6})", s)
    if not m:
        return False
    year = int(m.group(4))
    return m.group(5) in _COMPANY_CLASS and 1850 <= year <= 2100


# Regions tried when a number carries no country code. Ordered by the document
# locales this tool is expected to see; extend via policy for other deployments.
DEFAULT_REGIONS = ("IN", "US", "GB", "AU", "CA", "SG", "AE", "DE", "FR")


def valid_phone(s: str, regions: tuple[str, ...] = DEFAULT_REGIONS) -> bool:
    """Validate against several regions, not just India.

    The held-out test exposed this: the original was hard-wired to region "IN",
    which is fine for an Indian prospectus and useless on a support log carrying
    UK, US and Polish numbers. Locale binding is the single most common way a
    detector that scores 1.000 on its development corpus fails on real traffic.
    """
    if HAVE_PHONENUMBERS:
        for region in regions:
            try:
                n = phonenumbers.parse(s, region)
            except Exception:
                continue
            if phonenumbers.is_valid_number(n):
                return True
        try:
            n = phonenumbers.parse(s, regions[0])
            return phonenumbers.is_possible_number(n)
        except Exception:
            return False
    d = "".join(c for c in s if c.isdigit())
    return 7 <= len(d) <= 15


def valid_phone_in(s: str) -> bool:      # backwards-compatible alias
    return valid_phone(s)


def digit_shape(s: str) -> tuple[int, str]:
    """(digit count, separator skeleton) — used to make surrogates format-preserving."""
    digits = sum(c.isdigit() for c in s)
    skel = "".join("D" if c.isdigit() else c for c in s)
    return digits, skel
