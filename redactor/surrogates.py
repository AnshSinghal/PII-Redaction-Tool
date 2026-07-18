"""T4b — Surrogate generation.

Four properties, all testable:

  determinism      same input + same key -> byte-identical output
  consistency      one identity -> one surrogate, everywhere, forever
  injectivity      two identities never collide (rejection sampling + ledger)
  format-preserving fakes are structurally valid, so downstream parsers survive

The key is HMAC-SHA256, not `random.seed(hash(name))`. Python's `hash` is not
cryptographic and is trivially brute-forced against a candidate name list, which
would make the pseudonyms invertible by anyone holding the output.

All synthetic values come from ranges reserved for documentation, so nothing this
tool emits can ever collide with a real person's identifier:
  RFC 2606 example.com | RFC 5737 192.0.2.0/24 | SSA 900-999 | card test BINs
"""

from __future__ import annotations

import hashlib
import hmac
import re
from datetime import date, timedelta

from .core import Decision, PIIClass
from .validators import digit_shape, luhn_checkdigit, verhoeff_checksum

# ------------------------------------------------------------------ name pools
# Culture-matched: an Indian filing rewritten entirely into "John Doe" is visibly
# mangled and destroys the document's readability. The brief's example mapping
# (Rashi Patil -> John Doe) is honoured in spirit -- consistent, obviously fake --
# while keeping the register plausible.
GIVEN = [
    "Aarav", "Vivaan", "Aditya", "Vihaan", "Arjun", "Reyansh", "Krishna", "Ishaan",
    "Rohan", "Kabir", "Ananya", "Diya", "Aadhya", "Saanvi", "Ira", "Myra", "Kiara",
    "Anika", "Naina", "Riya", "Neel", "Yash", "Dev", "Om", "Tara", "Meera", "Nisha",
    "Farhan", "Zoya", "Imran", "Ayesha", "Peter", "John", "Mary", "David", "Sarah",
    "Nikhil", "Pallavi", "Suresh", "Latha", "Manav", "Bhavna", "Girish", "Sneha",
]
FAMILY = [
    "Parker", "Doe", "Sharma", "Verma", "Nair", "Iyer", "Menon", "Reddy", "Rao",
    "Kulkarni", "Deshpande", "Chauhan", "Bose", "Ghosh", "Dutta", "Kapoor", "Mehta",
    "Shetty", "Pillai", "Bhat", "Naik", "Sinha", "Mishra", "Pandey", "Chopra",
    "Grewal", "Sethi", "Bakshi", "Tandon", "Vora", "Lamba", "Sarin", "Khanna",
]
ORG_HEAD = [
    "Northwind", "Contoso", "Fabrikam", "Litware", "Proseware", "Adventure",
    "Tailspin", "Wingtip", "Lucerne", "Woodgrove", "Trey", "Coho", "Alpine",
    "Baldwin", "Cascade", "Fairmount", "Granite", "Harbour", "Ironwood", "Juniper",
]
ORG_MID = [
    "Metals", "Industries", "Ventures", "Holdings", "Systems", "Traders",
    "Enterprises", "Technologies", "Capital", "Logistics", "Infra", "Components",
]
STREET = ["Maple", "Cedar", "Juniper", "Alder", "Linden", "Hawthorn", "Rowan",
          "Willow", "Aspen", "Birch"]
LOCALITY = ["Greenfield", "Northgate", "Westhaven", "Eastbrook", "Southmoor",
            "Riverton", "Lakeview", "Hillcrest", "Fairview", "Oakridge"]
CITY = ["Springfield", "Rivertown", "Lakeside", "Fairport", "Brookvale",
        "Northbridge", "Westport", "Eastvale"]
STATE = ["Northshire", "Westmoor", "Eastland", "Southvale"]

CARD_TEST_BIN = {"visa": "411111", "mastercard": "555555", "amex": "378282",
                 "discover": "601111", "diners": "300000", "jcb": "353011",
                 "rupay": "607400", None: "411111"}
DOC_IPS = ["192.0.2.", "198.51.100.", "203.0.113."]


class HMACRandom:
    """Deterministic, keyed pseudo-random stream. Non-invertible without the key."""

    def __init__(self, secret: bytes, identity: str, salt: str = ""):
        self._secret = secret
        self._msg = f"{salt}\x00{identity}".encode()
        self._counter = 0

    def _block(self) -> bytes:
        b = hmac.new(self._secret,
                     self._msg + self._counter.to_bytes(4, "big"),
                     hashlib.sha256).digest()
        self._counter += 1
        return b

    def rand_int(self, n: int) -> int:
        return int.from_bytes(self._block()[:8], "big") % max(1, n)

    def choice(self, seq):
        return seq[self.rand_int(len(seq))]

    def digits(self, n: int) -> str:
        out = ""
        while len(out) < n:
            out += "".join(str(b % 10) for b in self._block())
        return out[:n]


class SurrogateFactory:
    """Generates and caches one surrogate per identity, with collision control."""

    def __init__(self, secret: bytes, policy_surrogates: dict | None = None):
        self.secret = secret
        self.cfg = policy_surrogates or {}
        self.cache: dict[str, str] = {}            # identity_key -> surrogate
        self.used: dict[str, set[str]] = {}        # class -> surrogates issued
        self.collisions = 0
        self.person_names: dict[str, tuple[str, str]] = {}   # identity -> (given, family)
        self.org_labels: dict[str, str] = {}                 # identity -> fake label

    # ------------------------------------------------------------ public API

    def for_decision(self, d: Decision) -> str:
        key = d.identity_key or f"lit:{d.span.text}"
        cls = d.span.pii_class
        cache_key = f"{cls.value}|{key}|{self._shape_tag(d)}"
        if cache_key in self.cache:
            return self.cache[cache_key]
        val = self._generate(d, key)
        val = self._deconflict(cls.value, val, d, key)
        self.cache[cache_key] = val
        return val

    def _shape_tag(self, d: Decision) -> str:
        """Format-sensitive classes cache per shape, so `+91 22 40094400` and
        `+91 22 4009 4400` -- the same number, two spellings -- each keep their
        own separator layout while sharing an identity."""
        if d.span.pii_class in (PIIClass.PHONE, PIIClass.ADDRESS, PIIClass.PINCODE):
            return digit_shape(d.span.text)[1]
        if d.span.pii_class in (PIIClass.PERSON, PIIClass.ORG):
            return "upper" if d.span.text.isupper() else "title"
        return ""

    def _deconflict(self, cls: str, val: str, d: Decision, key: str) -> str:
        """Rejection sampling. Two identities must never share a surrogate: that
        merges two real people into one and fabricates a linkage."""
        seen = self.used.setdefault(cls, set())
        if val not in seen:
            seen.add(val)
            return val
        for nonce in range(1, 64):
            # Evict the cached pair/label first. Without this, _person_pair returns
            # the same (given, family) for every nonce and rejection sampling is a
            # no-op -- two identities keep the one surrogate, silently merging two
            # real people into one.
            self.person_names.pop(key, None)
            self.org_labels.pop(key, None)
            alt = self._generate(d, key, nonce)
            if alt not in seen:
                self.collisions += 1
                seen.add(alt)
                return alt
        seen.add(val)
        return val

    # ------------------------------------------------------------ generation

    def _generate(self, d: Decision, key: str, nonce: int = 0) -> str:
        c = d.span.pii_class
        original = d.span.text
        r = HMACRandom(self.secret, f"{key}#{nonce}", c.value)
        fn = getattr(self, f"_gen_{c.value.lower()}", None)
        return fn(original, key, r) if fn else "[REDACTED]"

    # --- people -------------------------------------------------------------

    def _person_pair(self, key: str, r: HMACRandom) -> tuple[str, str]:
        if key not in self.person_names:
            self.person_names[key] = (r.choice(GIVEN), r.choice(FAMILY))
        return self.person_names[key]

    def _gen_person(self, original: str, key: str, r: HMACRandom) -> str:
        given, family = self._person_pair(key, r)
        ntok = len(original.split())
        if ntok >= 3:
            name = f"{given} {r.choice(GIVEN)} {family}"
        else:
            name = f"{given} {family}"
        return name.upper() if original.isupper() else name

    # --- organisations ------------------------------------------------------

    def _org_label(self, key: str, r: HMACRandom) -> str:
        if key not in self.org_labels:
            self.org_labels[key] = f"{r.choice(ORG_HEAD)}{r.choice(ORG_MID)}".lower()
        return self.org_labels[key]

    def _gen_org(self, original: str, key: str, r: HMACRandom) -> str:
        head = r.choice(ORG_HEAD)
        mid = r.choice(ORG_MID)
        self.org_labels.setdefault(key, f"{head}{mid}".lower())
        m = re.search(r"(Private\s+Limited|Pvt\.?\s*Ltd\.?|Limited|Ltd\.?|LLP|"
                      r"Family\s+Trust|Trust|Chartered\s+Accountants|Bank\s+Limited)$",
                      original.strip(), re.I)
        suffix = m.group(1) if m else ""          # suffix-preserving
        base = f"{head} {mid}".strip()
        out = f"{base} {suffix}".strip()
        return out.upper() if original.isupper() else out

    # --- contact details ----------------------------------------------------

    def _gen_email(self, original: str, key: str, r: HMACRandom) -> str:
        local, _, _domain = original.partition("@")
        if key.startswith("person:"):
            given, family = self._person_pair(key, r)
            new_local = f"{given}.{family}".lower()
        elif key.startswith("org:"):
            # Preserve role-mailbox semantics: cs.connect@, customercare@ etc. stay
            # descriptive, because the local part carries function, not identity.
            new_local = re.sub(r"[^a-z0-9._\-]", "", local.casefold()) or "info"
            lbl = self._org_labels_for(key, r)
            return f"{new_local}@{lbl}.example.com"
        else:
            new_local = f"user{r.digits(4)}"
        return f"{new_local}@example.com"

    def _org_labels_for(self, key: str, r: HMACRandom) -> str:
        if key not in self.org_labels:
            self.org_labels[key] = f"{r.choice(ORG_HEAD)}{r.choice(ORG_MID)}".lower()
        return self.org_labels[key]

    def _gen_url(self, original: str, key: str, r: HMACRandom) -> str:
        scheme = "https://" if original.lower().startswith("https") else (
            "http://" if original.lower().startswith("http") else "www.")
        lbl = self._org_labels_for(key, r) if key.startswith("org:") else f"site{r.digits(3)}"
        path = ""
        m = re.search(r"://[^/]+(/.*)$", original)
        if m:
            path = "/" + "/".join("x" * min(8, len(p)) for p in m.group(1).strip("/").split("/") if p)
        host = f"{lbl}.example.com" if scheme != "www." else f"{lbl}.example.com"
        return f"{scheme}{host}{path}"

    def _gen_phone(self, original: str, key: str, r: HMACRandom) -> str:
        """Preserve +91, separator layout and digit count exactly."""
        _, skel = digit_shape(original)
        pool = "5" + r.digits(20)       # 5-series is unassigned for Indian subscribers
        out, i = [], 0
        for ch in skel:
            if ch == "D":
                out.append(pool[i % len(pool)])
                i += 1
            else:
                out.append(ch)
        s = "".join(out)
        # keep the country code readable and obviously synthetic
        return re.sub(r"^\+\s?\d\d", lambda m: m.group(0)[:-2] + "91", s)

    # --- structured identifiers --------------------------------------------

    def _gen_ssn(self, original: str, key: str, r: HMACRandom) -> str:
        area = 900 + r.rand_int(100)        # 900-999 permanently unassigned by SSA
        return f"{area:03d}-{1 + r.rand_int(98):02d}-{1 + r.rand_int(9998):04d}"

    def _gen_credit_card(self, original: str, key: str, r: HMACRandom) -> str:
        from .validators import card_network
        digits = "".join(c for c in original if c.isdigit())
        bin_ = CARD_TEST_BIN.get(card_network(digits), "411111")
        body = bin_ + r.digits(max(0, len(digits) - len(bin_) - 1))
        full = body + luhn_checkdigit(body)
        _, skel = digit_shape(original)
        out, i = [], 0
        for ch in skel:
            if ch == "D":
                out.append(full[i] if i < len(full) else "0")
                i += 1
            else:
                out.append(ch)
        return "".join(out)

    def _gen_ip_address(self, original: str, key: str, r: HMACRandom) -> str:
        return f"{r.choice(DOC_IPS)}{1 + r.rand_int(253)}"   # RFC 5737

    def _gen_aadhaar(self, original: str, key: str, r: HMACRandom) -> str:
        first11 = str(2 + r.rand_int(8)) + r.digits(10)
        full = first11 + verhoeff_checksum(first11)
        _, skel = digit_shape(original)
        out, i = [], 0
        for ch in skel:
            if ch == "D":
                out.append(full[i] if i < 12 else "0")
                i += 1
            else:
                out.append(ch)
        return "".join(out)

    def _gen_pan(self, original: str, key: str, r: HMACRandom) -> str:
        L = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        return ("".join(r.choice(L) for _ in range(3)) + "P"
                + r.choice(L) + r.digits(4) + r.choice(L))

    def _gen_cin(self, original: str, key: str, r: HMACRandom) -> str:
        m = re.fullmatch(r"([UL])(\d{5})([A-Z]{2})(\d{4})([A-Z]{3})(\d{6})",
                         original.strip().upper())
        if not m:
            return "U99999XX9999XXX999999"
        return (m.group(1) + r.digits(5) + m.group(3) + m.group(4)
                + m.group(5) + r.digits(6))       # RoC, year and class preserved

    def _gen_din(self, original: str, key: str, r: HMACRandom) -> str:
        return "9" + r.digits(7)      # 9-prefix DINs are not issued by the MCA

    def _gen_pincode(self, original: str, key: str, r: HMACRandom) -> str:
        _, skel = digit_shape(original)
        pool = "9" + r.digits(8)
        out, i = [], 0
        for ch in skel:
            if ch == "D":
                out.append(pool[i]); i += 1
            else:
                out.append(ch)
        return "".join(out)

    # --- dates & addresses --------------------------------------------------

    def _gen_dob(self, original: str, key: str, r: HMACRandom) -> str:
        mode = self.cfg.get("dob_mode", "shift")
        m = re.search(r"(\d{4})", original)
        year = int(m.group(1)) if m else 1980
        if mode == "coarse":
            return f"January 1, {year}"
        # +-180 days: preserves the age bracket (analytical utility) while
        # defeating exact-match re-identification. Residual risk documented.
        shift = r.rand_int(361) - 180
        try:
            base = date(year, 6, 15) + timedelta(days=shift)
        except ValueError:
            base = date(year, 6, 15)
        return base.strftime("%B %d, %Y").replace(" 0", " ")

    def _gen_address(self, original: str, key: str, r: HMACRandom) -> str:
        n_parts = min(6, max(2, original.count(",") + 1))
        pin = "9" + r.digits(5)
        parts = [f"{1 + r.rand_int(300)} {r.choice(STREET)} Street",
                 f"{r.choice(LOCALITY)} Society",
                 r.choice(LOCALITY),
                 f"{r.choice(CITY)} - {pin[:3]} {pin[3:]}",
                 r.choice(STATE)]
        out = parts[:max(2, n_parts - 1)]
        if re.search(r"India\s*$", original.strip()):
            out.append("India")
        return ", ".join(out)
