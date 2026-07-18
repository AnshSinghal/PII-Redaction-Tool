"""T4a — Entity resolution.

Spans are not identities. `Kushal Subbayya Hegde`, `KUSHAL SUBBAYYA HEGDE`,
`Kushal Hegde` and `KushalSubbayya Hegde` are four spans and one person; if they
receive four different pseudonyms the document becomes incoherent, and if two
*different* people receive the same pseudonym we have fabricated a relationship
that never existed -- arguably worse than a missed redaction.

The cross-modal step is the one that prevents a real leak. In this document,
`Siddharth Jadhav` and `siddharth.jadhav@hdfcbank.com` are the same person; and
`KSH International Limited`, `kshinternational.com`, `cs.connect@kshinternational.com`,
`https://kshinternational.com/investor-relations/...` and `U28129PN1979PLC141032`
are five surfaces of one identity. Redacting four of five leaks all five.
"""

from __future__ import annotations

import re
from collections import defaultdict

from .core import Decision, PIIClass

CORP_SUFFIX_RE = re.compile(
    r"\b(private\s+limited|pvt\.?\s*ltd\.?|limited|ltd\.?|llp|family\s+trust|trust|"
    r"chartered\s+accountants)\b", re.I)


def norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip(" .,;:").casefold()


def damerau_levenshtein(a: str, b: str, cap: int = 3) -> int:
    """Bounded edit distance including transpositions.

    Needed because the source document contains
    `Sarthak.malvadkar@kshinterantional.com` -- note the transposed 'an'. Exact
    domain-set matching misses it, and the person's email survives redaction.
    """
    if abs(len(a) - len(b)) > cap:
        return cap + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > cap:
            return cap + 1
        prev2, prev = prev, cur
    return prev[-1]


def jaro_winkler(a: str, b: str) -> float:
    if a == b:
        return 1.0
    if not a or not b:
        return 0.0
    window = max(len(a), len(b)) // 2 - 1
    ma = [False] * len(a)
    mb = [False] * len(b)
    matches = 0
    for i, ca in enumerate(a):
        for j in range(max(0, i - window), min(len(b), i + window + 1)):
            if not mb[j] and b[j] == ca:
                ma[i] = mb[j] = True
                matches += 1
                break
    if not matches:
        return 0.0
    sa = [a[i] for i in range(len(a)) if ma[i]]
    sb = [b[j] for j in range(len(b)) if mb[j]]
    trans = sum(1 for x, y in zip(sa, sb) if x != y) // 2
    j = (matches / len(a) + matches / len(b)
         + (matches - trans) / matches) / 3
    prefix = 0
    for x, y in zip(a[:4], b[:4]):
        if x != y:
            break
        prefix += 1
    return j + prefix * 0.1 * (1 - j)


def person_key(name: str) -> str:
    """Canonical identity key for a person.

    Uses (first-5-of-given-name, family-name), which merges
    `Kushal Subbayya Hegde` / `Kushal Hegde` / `KushalSubbayya Hegde` while keeping
    `Rohit Kushal Hegde` distinct. Trade-off: two genuinely different people whose
    given names share a 5-character prefix and whose surname matches would merge.
    Documented in the README as a residual risk.
    """
    toks = [t for t in re.split(r"\s+", norm(name)) if t]
    if not toks:
        return "person:?"
    if len(toks) == 1:
        return f"person:{toks[0]}"
    return f"person:{toks[0][:5]}|{toks[-1]}"


def org_key(name: str) -> str:
    base = CORP_SUFFIX_RE.sub("", norm(name)).strip(" .,&-")
    base = re.sub(r"\b(the|and|of|our|company)\b", "", base).strip()
    return f"org:{re.sub(r'[^a-z0-9]', '', base)}"


def domain_label(host: str) -> str:
    host = re.sub(r"^https?://", "", host.casefold()).split("/")[0].split(":")[0]
    parts = [p for p in host.split(".") if p not in ("www",)]
    if len(parts) >= 3 and parts[-2] in ("co", "com", "net", "org", "gov", "ac"):
        return parts[-3]
    return parts[-2] if len(parts) >= 2 else (parts[0] if parts else "")


class IdentityGraph:
    """Assigns a stable identity_key to every REDACT decision."""

    def __init__(self):
        self.org_index: dict[str, str] = {}      # normalised label -> org key
        self.person_index: dict[str, str] = {}   # "first last" tokens -> person key
        self.links: dict[str, str] = {}          # span text -> identity key
        self.members: dict[str, set[str]] = defaultdict(set)
        self.stats: dict[str, int] = defaultdict(int)

    # ---------------------------------------------------------------- build

    def build(self, decisions: list[Decision]) -> None:
        red = [d for d in decisions if d.action == "REDACT"]

        # 1. direct keys for the closed classes
        for d in red:
            c, t = d.span.pii_class, d.span.text
            if c is PIIClass.PERSON:
                k = person_key(t)
                for tok in re.split(r"\s+", norm(t)):
                    if len(tok) > 2:
                        self.person_index.setdefault(tok, k)
            elif c is PIIClass.ORG:
                k = org_key(t)
                lbl = k.split(":", 1)[1]
                if lbl:
                    self.org_index.setdefault(lbl, k)
            else:
                continue
            d.identity_key = k
            self.members[k].add(t)

        # 2. cross-modal: URLs and email domains attach to organisations
        for d in red:
            if d.span.pii_class in (PIIClass.URL, PIIClass.EMAIL):
                host = (d.span.evidence.get("host")
                        or d.span.evidence.get("domain") or d.span.text)
                lbl = domain_label(host)
                k = self._match_org(lbl)
                if k:
                    d.identity_key = k
                    self.members[k].add(lbl)
                    self.stats["domain_linked"] += 1
                elif lbl:
                    k = f"org:{lbl}"
                    self.org_index.setdefault(lbl, k)
                    d.identity_key = k

        # 3. cross-modal: email local part attaches to a person
        for d in red:
            if d.span.pii_class is not PIIClass.EMAIL:
                continue
            local = (d.span.evidence.get("local") or d.span.text.split("@")[0])
            pk = self._match_person(local)
            if pk:
                d.identity_key = pk          # person link beats the org link
                self.members[pk].add(d.span.text)
                self.stats["email_person_linked"] += 1

        # 4. remaining classes: identity is the normalised literal
        for d in red:
            if d.identity_key is None:
                d.identity_key = f"{d.span.pii_class.value.lower()}:{norm(d.span.text)}"
                self.members[d.identity_key].add(d.span.text)

    # --------------------------------------------------------------- lookup

    def _match_org(self, label: str) -> str | None:
        if not label:
            return None
        if label in self.org_index:
            return self.org_index[label]
        best, best_d = None, 99
        for known, k in self.org_index.items():
            if not known:
                continue
            if known.startswith(label) or label.startswith(known):
                return k
            d = damerau_levenshtein(label, known, cap=2)
            if d <= 2 and d < best_d:
                best, best_d = k, d
        if best:
            self.stats["fuzzy_domain_match"] += 1
        return best

    def _match_person(self, local: str) -> str | None:
        toks = [t for t in re.split(r"[._\-+0-9]+", local.casefold()) if len(t) > 2]
        if not toks:
            return None
        hits = {self.person_index[t] for t in toks if t in self.person_index}
        if len(hits) == 1:
            return next(iter(hits))
        if hits:
            return None  # ambiguous: two people share this local part
        best, best_s = None, 0.0
        for t in toks:
            for known, k in self.person_index.items():
                s = jaro_winkler(t, known)
                if s > best_s:
                    best, best_s = k, s
        return best if best_s >= 0.93 else None
