"""T2 / Layer 1 — pattern recognizers.

Every recognizer here is `regex -> validator -> confidence`. Patterns alone are
recall instruments; the validator is what makes them safe to act on.

Regexes are compiled once at import and written without nested unbounded
quantifiers (no `(\\w+\\s*)+`), which is the shape that causes catastrophic
backtracking. See security.redos_fuzz for the CI check that enforces this.
"""

from __future__ import annotations

import re
from typing import Iterable

from .core import PIIClass, RawSpan, TextPlane
from .validators import (
    card_network, valid_card, valid_cin, valid_ipv4, valid_pan, valid_phone,
    valid_ssn, verhoeff,
)


class PatternRecognizer:
    """Base: find candidates by regex, gate them through a validator."""

    pii_class: PIIClass
    version = "v1"
    pattern: re.Pattern
    base_conf = 0.75
    group = 0

    def validate(self, text: str, plane: TextPlane, start: int) -> tuple[bool, float, dict]:
        return True, self.base_conf, {}

    def scan(self, plane: TextPlane) -> Iterable[RawSpan]:
        name = f"{self.__class__.__name__.lower()}.{self.version}"
        for m in self.pattern.finditer(plane.text):
            s, e = m.span(self.group)
            txt = m.group(self.group)
            ok, conf, ev = self.validate(txt, plane, s)
            if ok:
                yield RawSpan(s, e, txt, self.pii_class, conf, name, ev)


# ------------------------------------------------------------------------ email

class EmailRecognizer(PatternRecognizer):
    pii_class = PIIClass.EMAIL
    version = "v3"
    pattern = re.compile(
        r"[A-Za-z0-9](?:[A-Za-z0-9._%+\-]{0,63})@"
        r"(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.){1,4}[A-Za-z]{2,24}"
    )
    _NOT_TLD = {"png", "jpg", "jpeg", "gif", "docx", "pdf", "xml", "zip", "doc", "xlsx"}

    def validate(self, text, plane, start):
        tld = text.rsplit(".", 1)[-1].lower()
        if tld in self._NOT_TLD:
            return False, 0.0, {}
        local, _, domain = text.partition("@")
        return True, 0.97, {"domain": domain.lower(), "local": local.lower()}


# ------------------------------------------------------------------------ phone

class PhoneRecognizer(PatternRecognizer):
    """Indian formats seen in this corpus, all six variants:

        + 91 20 4505 3237 | +91 22 40094400 | +91-20-26234000
        +91 81081 14949   | 022-68052182    | + 91 91586 40360
    """

    pii_class = PIIClass.PHONE
    version = "v4"
    pattern = re.compile(
        # International: any country code, then 6-14 digits with common separators.
        r"(?:\+\s?\d{1,3}[\s\-.]?(?:\(\d{1,4}\)[\s\-.]?)?"
        r"\d{2,5}[\s\-.]?\d{2,5}(?:[\s\-.]?\d{0,5})?"
        # National trunk form: 020 7183 4477, 022-68052182, (415) 555-0142
        r"|\b\(?0\d{1,4}\)?[\s\-.]\d{3,4}[\s\-.]?\d{3,6}\b"
        r"|\(\d{3}\)\s?\d{3}[\s\-.]\d{4}\b"
        r"|\b\d{3,5}[\s\-]\d{6,8}\b(?=\s*(?:$|[,.;)]))"
        r")"
    )

    def validate(self, text, plane, start):
        t = text.strip().rstrip(",.;")
        digits = sum(c.isdigit() for c in t)
        if digits < 8:
            return False, 0.0, {}
        left = plane.left_context(start, 30).lower()
        cued = any(k in left for k in ("tel", "phone", "mobile", "fax", "contact"))
        if not valid_phone(t):
            # Structural fallback: an explicit +91 prefix with 10-12 digits is a
            # phone even when libphonenumber rejects the exact grouping.
            if not (t.startswith("+") and 10 <= digits <= 13):
                return False, 0.0, {}
            return True, 0.72 + (0.15 if cued else 0.0), {"validator": "structural"}
        return True, 0.88 + (0.10 if cued else 0.0), {"validator": "phonenumbers"}


# -------------------------------------------------------------------------- ssn

class SSNRecognizer(PatternRecognizer):
    pii_class = PIIClass.SSN
    version = "v2"
    pattern = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")

    def validate(self, text, plane, start):
        if not valid_ssn(text):
            return False, 0.0, {}
        left = plane.left_context(start, 40).lower()
        cue = any(k in left for k in ("ssn", "social security", "tax id", "tin"))
        return True, 0.92 + (0.07 if cue else 0.0), {"validator": "ssa_structural"}


# ------------------------------------------------------------------ credit card

class CreditCardRecognizer(PatternRecognizer):
    pii_class = PIIClass.CREDIT_CARD
    version = "v2"
    pattern = re.compile(r"\b(?:\d[ \-]?){12,18}\d\b")

    def validate(self, text, plane, start):
        if not valid_card(text):
            return False, 0.0, {}
        return True, 0.95, {"validator": "luhn", "network": card_network(text)}


# --------------------------------------------------------------------- ipv4

class IPv4Recognizer(PatternRecognizer):
    pii_class = PIIClass.IP_ADDRESS
    version = "v2"
    pattern = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

    def validate(self, text, plane, start):
        ok, scope = valid_ipv4(text)
        if not ok:
            return False, 0.0, {}
        # Version strings ("Ind AS 1.2.3.4") and section refs are the FP risk here.
        left = plane.left_context(start, 30).lower()
        if any(k in left for k in ("version", "clause", "regulation", "para")):
            return False, 0.0, {}
        conf = {"public": 0.93, "private": 0.80, "documentation": 0.55,
                "loopback": 0.50}[scope]
        return True, conf, {"scope": scope}


# ------------------------------------------------------------------- india IDs

class PANRecognizer(PatternRecognizer):
    pii_class = PIIClass.PAN
    version = "v1"
    pattern = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")

    def validate(self, text, plane, start):
        return (True, 0.90, {"validator": "pan_structural"}) if valid_pan(text) else (False, 0.0, {})


class AadhaarRecognizer(PatternRecognizer):
    pii_class = PIIClass.AADHAAR
    version = "v1"
    pattern = re.compile(r"\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b")

    def validate(self, text, plane, start):
        if not verhoeff(text):
            return False, 0.0, {}
        return True, 0.93, {"validator": "verhoeff"}


class CINRecognizer(PatternRecognizer):
    pii_class = PIIClass.CIN
    version = "v1"
    pattern = re.compile(r"\b[UL]\d{5}[A-Z]{2}\d{4}[A-Z]{3}\d{6}\b")

    def validate(self, text, plane, start):
        return (True, 0.97, {"validator": "cin_structural"}) if valid_cin(text) else (False, 0.0, {})


class DINRecognizer(PatternRecognizer):
    """The measured 50%-precision trap.

    Eight real DINs sit in a table column headed 'DIN'. Eight false positives are
    fragments of phone numbers (30752929, 45053237, ...) and a BSE circular
    reference. The digits are identical; only the context differs. So this
    recognizer emits a low base confidence and lets the context scorer decide.
    """

    pii_class = PIIClass.DIN
    version = "v2"
    pattern = re.compile(r"\b\d{8}\b")

    def validate(self, text, plane, start):
        left = plane.left_context(start, 45)
        low = left.lower()
        # Hard veto: inside or adjacent to a phone number / reference number.
        if re.search(r"[\d\)\-]\s*$", left) or any(
            k in low for k in ("tel", "phone", "fax", "circular", "reference number",
                               "reference no", "isin", "+91")
        ):
            return False, 0.0, {}
        hdr = plane.table_header_for(start) or ""
        in_din_col = "din" in hdr.lower()
        cued = "din" in low or "director identification" in low
        if not (in_din_col or cued):
            return False, 0.0, {}
        return True, 0.55, {"table_header": hdr, "cue": cued}


class PincodeRecognizer(PatternRecognizer):
    """Suppressed unless it lands inside an ADDRESS span (arbitration enforces this).

    Measured false positives if left ungated: 141032 (company registration number)
    and 140388 (a chartered engineer's registration number).
    """

    pii_class = PIIClass.PINCODE
    version = "v2"
    pattern = re.compile(r"\b[1-9]\d{2}\s?\d{3}\b")

    def validate(self, text, plane, start):
        left = plane.left_context(start, 25).lower()
        if any(k in left for k in ("number:", "number :", "no.:", "no. :",
                                   "registration", "bearing", "page")):
            return False, 0.0, {}
        return True, 0.45, {}


class URLRecognizer(PatternRecognizer):
    pii_class = PIIClass.URL
    version = "v2"
    pattern = re.compile(
        r"(?:https?://|www\.)[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{3,180}"
    )
    _PUBLIC = ("sebi.gov.in", "bseindia.com", "nseindia.com", "rbi.org.in",
               "mca.gov.in", "irdai.gov.in", "incometax.gov.in")

    def validate(self, text, plane, start):
        t = text.rstrip(".,;)")
        low = t.lower()
        if any(d in low for d in self._PUBLIC):
            return False, 0.0, {}  # regulator websites are not PII
        host = re.sub(r"^https?://", "", low).split("/")[0]
        return True, 0.80, {"host": host}


# ------------------------------------------------------------------- birthdate

_MONTHS = ("January|February|March|April|May|June|July|August|September|"
           "October|November|December")


class DOBRecognizer(PatternRecognizer):
    """Dates are the largest false-positive surface in this corpus: 276 long-form
    dates, essentially all of them corporate (incorporation, board resolutions,
    bid dates). A DOB is therefore recognised only on a positive contextual cue,
    never on date shape alone.
    """

    pii_class = PIIClass.DOB
    version = "v3"
    pattern = re.compile(
        rf"\b(?:{_MONTHS})\s+\d{{1,2}},\s*\d{{4}}\b"
        rf"|\b\d{{1,2}}\s+(?:{_MONTHS})\s+\d{{4}}\b"
        rf"|\b\d{{1,2}}[/\-]\d{{1,2}}[/\-]\d{{4}}\b"
    )
    CUES = ("date of birth", "dob", "born on", "birth date", "d.o.b", "date of  birth")
    VETO = ("dated", "resolution", "meeting held", "certificate", "circular",
            "with effect from", "as on", "incorporated", "amended", "notified",
            "letter", "agreement", "financial year", "quarter ended", "period ended",
            "year ended", "approved", "passed", "issued", "filed", "listed")

    def validate(self, text, plane, start):
        left = plane.left_context(start, 70).lower()
        if any(c in left for c in self.CUES):
            return True, 0.90, {"cue": "explicit_dob"}
        if any(v in left for v in self.VETO):
            return False, 0.0, {}
        # No cue either way: emit far below threshold so it lands in REVIEW, not REDACT.
        return True, 0.20, {"cue": "none"}


L1_RECOGNIZERS = [
    EmailRecognizer(), PhoneRecognizer(), SSNRecognizer(), CreditCardRecognizer(),
    IPv4Recognizer(), PANRecognizer(), AadhaarRecognizer(), CINRecognizer(),
    DINRecognizer(), PincodeRecognizer(), URLRecognizer(), DOBRecognizer(),
]
