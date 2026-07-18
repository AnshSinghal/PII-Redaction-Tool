"""T2 / Layers 2-3 — open-class entities: PERSON, ORG, ADDRESS.

The controlling idea is **bootstrap then propagate**:

  1. Harvest names from *structurally unambiguous* positions -- a table column
     headed "Name", a "Contact Person:" label, "the chief executive officer of our
     Company, being X". These are near-100% precision.
  2. Add candidates from statistical NER, which has better recall but drifts.
  3. Propagate every accepted identity across the whole document with an exact
     matcher.

Step 3 is what makes recall robust. spaCy tags `Eric Bacha/` and misses the four
names after it; once "Eric Bacha" is in the gazetteer, all of its occurrences are
found regardless of what the model does. The model contributes discovery, not
coverage -- so a weaker/quantised model degrades discovery gracefully instead of
punching holes in coverage.
"""

from __future__ import annotations

import re
from typing import Iterable

from .core import CELL_SEP, PARA_SEP, PIIClass, RawSpan, TextPlane

# --------------------------------------------------------------- deny-lists

# Statutory bodies, regulatory concepts and document furniture. A general-purpose
# ORG model will confidently pseudonymise "Securities and Exchange Board of India",
# producing a filing in which the regulator has been renamed. This list is a hard
# veto applied before arbitration, not a confidence penalty.
DENY_TERMS = {
    # regulators / exchanges / statutes
    "sebi", "bse", "nse", "rbi", "roc", "mca", "icai", "irdai", "cbdt", "npci",
    "securities and exchange board of india", "reserve bank of india",
    "bse limited", "nse limited", "national stock exchange", "bombay stock exchange",
    "registrar of companies", "companies act", "companies act, 2013",
    "companies act, 1956", "sebi icdr regulations", "sebi listing regulations",
    "income tax act", "depositories act", "scra", "scrr", "fema", "gst",
    "ministry of corporate affairs", "government of india", "supreme court",
    "lok sabha", "rajya sabha", "parliament", "union budget", "finance bill",
    "high court", "national company law tribunal", "nclt",
    # offer-document furniture
    "red herring prospectus", "draft red herring prospectus", "prospectus",
    "book running lead managers", "book running lead manager", "brlm", "brlms",
    "anchor investor", "anchor investors", "equity shares", "equity share",
    "offer for sale", "fresh issue", "offer price", "price band", "floor price",
    "cap price", "bid", "bidder", "bidders", "qualified institutional buyers",
    "qib", "qibs", "non-institutional investors", "retail individual investors",
    "mutual fund", "mutual funds", "self certified syndicate banks", "scsb",
    "scsbs", "asba", "upi", "upi id", "designated intermediaries", "syndicate",
    "stock exchanges", "stock exchange", "designated stock exchange",
    "board of directors", "board", "audit committee", "csr committee",
    "nomination and remuneration committee", "risk management committee",
    "stakeholders relationship committee", "ipo committee",
    "promoter group", "promoters", "promoter", "promoter selling shareholders",
    "key managerial personnel", "kmp", "senior management", "materiality policy",
    "memorandum of association", "articles of association", "moa", "aoa",
    "restated financial statements", "general information document",
    "group companies", "group entities", "subsidiary", "subsidiaries",
    "financial express", "jansatta", "loksatta",
    "india", "indian", "maharashtra", "pune", "mumbai", "bombay", "delhi",
    "madhya pradesh", "bhopal", "gujarat", "karnataka",
    "ind as", "gaap", "ebitda", "pat", "roce", "capex",
    # defined terms in this filing that look like names
    "parents branch", "rajesh branch", "sangeeta branch", "rakhi branch",
    "rohit branch", "family branch", "family branches", "selling shareholder",
    "selling shareholders", "acknowledgement slip", "acknowledgment slip",
    "share transfer agents", "secondary transfer", "reference rate",
    "key managerial", "securities premium account", "tax deducted",
    "schedule xiii", "circuit kilometers", "mega volt-amperes", "photo voltaic",
    "air conditioning",
}

# Words that must never begin or end a PERSON span (title bleed).
TITLE_WORDS = {
    "mr", "mrs", "ms", "dr", "shri", "smt", "prof", "chairman", "chairperson",
    "director", "managing", "joint", "whole-time", "wholetime", "executive",
    "independent", "non-executive", "chief", "officer", "company", "secretary",
    "compliance", "promoter", "auditor", "auditors", "statutory", "president",
    "vice", "senior", "manager", "head", "partner", "member", "trustee", "the",
    "our", "his", "her", "their", "and", "of", "to", "by", "for", "being",
    "namely", "contact", "person", "name", "designation", "address", "din",
    "website", "email", "e-mail", "telephone", "tel", "fax", "mobile", "branch",
}

# Tokens that mark a place or building rather than a person. Without these,
# "Appasaheb Marathe Marg" and "Pushpakamal Apartment" are indistinguishable from
# names by shape alone -- both are sequences of capitalised words.
PLACE_TOKENS = {
    "marg", "road", "lane", "nagar", "chambers", "house", "apartment", "apartments",
    "society", "taluka", "village", "complex", "colony", "gymkhana", "hospital",
    "showroom", "facility", "park", "tower", "wing", "floor", "building", "centre",
    "center", "block", "east", "west", "north", "south", "monte", "khed", "opp",
    "estate", "plaza", "chowk", "peth", "gaon", "wadi", "puram", "bhavan", "sadan",
    "reclamation", "churchgate", "parner", "khalumbre", "gymkhana",
}

# (?i:...) scopes case-insensitivity to the suffix alone. Applying re.IGNORECASE
# to the whole harvest pattern also makes [A-Z] match lowercase, which turns every
# ordinary word into a candidate company-name token and harvests bare suffixes
# ("Private Limited", "Family Trust") as if they were organisations.
# International legal suffixes. The held-out test missed "Vantorel Manufacturing
# GmbH", "Nordveil Shipping AS" and "Pinehollow Industries Inc" because the list
# covered only Indian and UK forms.
#
# Deliberately EXCLUDED: bare "Company" and "Co.". They are legal suffixes in some
# jurisdictions, but in a prospectus "Company" is ubiquitous ordinary vocabulary --
# including it made "Sarthak Malvadkar Company Secretary and Compliance Officer"
# parse as an organisation named "Sarthak Malvadkar Company", which then vetoed the
# Company Secretary as a person and dropped him from redaction entirely. A suffix
# is only useful if it is rare in running prose.
# Legal suffixes, split by ambiguity.
#
#   LONG forms match case-insensitively: "Limited" / "LIMITED" / "limited" are all
#   unambiguous, and the cover page renders company names in caps.
#
#   SHORT forms must match the source's own capitalisation. "AS" is Norwegian
#   Aksjeselskap -- but matched case-insensitively it also matches the English word
#   "as", which harvested "SEBI ICDR Regulations and as" as an organisation and
#   pseudonymised the securities regulator three times. Same trap as bare
#   "Company": a suffix is only useful if it cannot be confused with running prose.
_SUFFIX_LONG = (
    r"Private\s+Limited|Pvt\.?\s*Ltd\.?|Limited|Ltd\.?|LLP|LLC|L\.L\.C\.|"
    r"Incorporated|Inc\.?|Corporation|Corp\.?|PLC|P\.L\.C\.|GmbH|"
    r"Pty\.?\s*Ltd\.?|Pte\.?\s*Ltd\.?|S\.A\.R\.L\.|SARL|"
    r"Family\s+Trust|Trust|Chartered\s+Accountants|Bank\s+Limited"
)
_SUFFIX_SHORT = (
    r"A/S|ApS|Oyj|Oy|SpA|S\.p\.A\.|S\.A\.|N\.V\.|B\.V\.|K\.K\.|"
    r"AS|SA|AG|AB|NV|BV|KK"
)
CORP_SUFFIX = rf"(?:(?i:{_SUFFIX_LONG})|(?:{_SUFFIX_SHORT}))"


CORP_SUFFIX_TAIL = re.compile(rf"(?:\s|^){CORP_SUFFIX}\.?\s*$")


def _norm(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip(" .,;:").lower()


def _clean_person(s: str) -> str:
    """Strip titles and connectors from both ends of a candidate name."""
    toks = [t for t in re.split(r"\s+", s.strip()) if t]
    while toks and _norm(toks[0]).strip(".") in TITLE_WORDS:
        toks.pop(0)
    while toks and _norm(toks[-1]).strip(".") in TITLE_WORDS:
        toks.pop()
    return " ".join(toks).strip(" .,;:/")


def build_common_tokens(text: str, min_count: int = 3) -> set[str]:
    """Tokens that appear *lowercase* in running prose are common words, not names.

    A data-driven substitute for an ever-growing manual stop-list: "hegde",
    "malvadkar" and "gopalkrishnan" never occur lowercase in this document, while
    "transfer", "operational", "measures" and "slip" occur many times. One pass
    over the corpus replaces dozens of hand-written veto rules and adapts to any
    new document. Trade-off: a genuine surname that is also a common English word
    ("Bank", "Rose") would be suppressed -- documented in the README.
    """
    from collections import Counter
    # Email addresses and URLs must be excluded first. Otherwise
    # "eric.bacha@hdfcbank.com" teaches the filter that "bacha" is a common
    # lowercase word, and the census then vetoes the very person whose address
    # it is -- a self-inflicted false negative on five bankers in this corpus.
    prose = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+", " ", text)
    prose = re.sub(r"(?:https?://|www\.)\S+", " ", prose)
    counts = Counter(re.findall(r"(?<![.\-@])\b[a-z]{3,}\b(?![.\-@])", prose))
    return {w for w, c in counts.items() if c >= min_count}


def _plausible_person(name: str, common: set[str] | None = None,
                      org_prefixes: set[str] | None = None) -> bool:
    toks = name.split()
    if not (2 <= len(toks) <= 4):
        return False
    if _norm(name) in DENY_TERMS:
        return False
    if any(_norm(t) in DENY_TERMS for t in toks):
        return False
    for t in toks:
        if not re.fullmatch(r"[A-Z][A-Za-z'’\-\.]{1,20}", t):
            return False
    # Anchored: a legal suffix ends a company name. An unanchored search makes
    # two-letter suffixes match inside ordinary surnames.
    if CORP_SUFFIX_TAIL.search(name):
        return False
    low: list[str] = []
    for t in toks:
        low.extend(p for p in re.split(r"[-–]", t.lower().strip(".")) if p)
    if any(t in PLACE_TOKENS for t in low):
        return False
    # Short all-caps tokens are acronyms ("Gopal BO", "Bidder's DP ID"), and a
    # possessive marks a role rather than a name.
    if any(t.isupper() and len(t) <= 3 for t in toks) and not name.isupper():
        return False
    if "’" in name or "'" in name:
        return False
    if common and any(t in common for t in low):
        return False
    # "Waterloo Industrial Park" is the head of an organisation name, not a person.
    if org_prefixes and _norm(name) in org_prefixes:
        return False
    return True


# --------------------------------------------------------- structural harvest

# Positions where a name is announced by the document's own structure.
_NAME_CUES = [
    re.compile(r"Contact\s+Person\s*:?\s*([^\ue000\ue001|]{3,120})", re.I),
    re.compile(r"\bbeing\s+((?:[A-Z][A-Za-z'’\-\.]+\s+){1,3}[A-Z][A-Za-z'’\-\.]+)"),
    re.compile(r"\bnamely,?\s+((?:[A-Z][A-Za-z'’\-\.]+\s+){1,3}[A-Z][A-Za-z'’\-\.]+)"),
    re.compile(r"\bof\s+our\s+Company,?\s+(?:being|namely),?\s+"
               r"((?:[A-Z][A-Za-z'’\-\.]+\s+){1,3}[A-Z][A-Za-z'’\-\.]+)"),
]


class EntityHarvester:
    """Discovers identities, then hands them to the gazetteer for propagation."""

    def __init__(self, use_ner: bool = True, n_process: int = 1):
        self.use_ner = use_ner
        self._nlp = None
        self.model_name = "none"
        self.n_process = n_process
        self.discovery: dict[str, list[str]] = {"structural": [], "ner": [], "table": []}

    # -- discovery -----------------------------------------------------------

    def harvest_persons(self, plane: TextPlane,
                        org_names: set[str] | None = None) -> set[str]:
        found: set[str] = set()
        text = plane.text
        common = build_common_tokens(text)
        orgpx: set[str] = set()
        for o in (org_names or set()):
            toks = o.split()
            for k in range(2, len(toks) + 1):
                orgpx.add(_norm(" ".join(toks[:k])))

        # (a) label cues, including slash-delimited runs of several names
        for pat in _NAME_CUES:
            for m in pat.finditer(text):
                blob = m.group(1)
                for piece in re.split(r"\s*[/,]\s*|\s+and\s+", blob):
                    nm = _clean_person(piece)
                    if _plausible_person(nm, common, orgpx):
                        found.add(nm)
                        self.discovery["structural"].append(nm)

        # (b) table columns headed "Name"
        for m in re.finditer(r"[^\ue000\ue001]{2,90}", text):
            hdr = plane.table_header_for(m.start())
            if hdr and _norm(hdr) in ("name", "name of director", "names",
                                      "name of the director", "particulars"):
                nm = _clean_person(m.group(0))
                if _plausible_person(nm, common, orgpx):
                    found.add(nm)
                    self.discovery["table"].append(nm)

        # (c) surname propagation. Once a family name is known from any identity,
        # "<Capitalised> <KnownSurname>" is almost certainly another person -- a
        # relative, or the same person under a coreference variant. This recovers
        # names that appear only in running prose with no label cue ("transfer of
        # shares to Rajesh Hegde by Vijay Hegde"), where NER coverage is a coin
        # flip and swapping model size trades one miss for another.
        surnames = {n.split()[-1] for n in found if len(n.split()) >= 2}
        surnames = {sn for sn in surnames
                    if len(sn) >= 4 and sum(1 for n in found if n.endswith(sn)) >= 2}
        if surnames:
            pat = re.compile(
                r"\b([A-Z][a-z’'\-]{2,15}(?:\s+[A-Z][a-z’'\-]{2,15})?\s+(?:"
                + "|".join(re.escape(sn) for sn in surnames) + r"))\b")
            for m in pat.finditer(text):
                nm = _clean_person(m.group(1))
                if _plausible_person(nm, common, orgpx):
                    found.add(nm)
                    self.discovery.setdefault("surname", []).append(nm)

        # (d) statistical NER
        if self.use_ner:
            for nm in self._ner_persons(text):
                nm = _clean_person(nm)
                if _plausible_person(nm, common, orgpx):
                    found.add(nm)
                    self.discovery["ner"].append(nm)
        return found

    def harvest_orgs(self, plane: TextPlane) -> set[str]:
        """Corporate-suffix anchoring. Very high precision in filings, because an
        entity name in this register almost always terminates in a legal suffix."""
        found: set[str] = set()
        # Case-insensitive suffix: the cover page renders the issuer as
        # "KSH INTERNATIONAL LIMITED", and a case-sensitive `Limited` misses every
        # all-caps company name in the document -- including the issuer's own.
        pat = re.compile(
            rf"\b((?:[A-Z][A-Za-z&'’\.\-]*|&|of|and|for|the|in|VI+|IX|IV|V|II|III)"
            rf"(?:\s+(?:[A-Z][A-Za-z&'’\.\-]*|&|of|and|for|the|in|VI+|IX|IV|V|II|III)){{0,6}}"
            rf"\s+{CORP_SUFFIX}\b)"
        )
        for m in pat.finditer(plane.text):
            nm = re.sub(r"\s+", " ", m.group(1)).strip(" .,;:")
            toks = nm.split()
            while toks and _norm(toks[0]) in {"the", "and", "of", "for", "in", "our",
                                              "by", "to", "with", "a", "vendor",
                                              "supplier", "merchant", "client",
                                              "customer", "company", "at", "from"}:
                toks.pop(0)
            nm = " ".join(toks)
            # "Helena Vasquez of Pinehollow Industries Inc" -- the connector tokens
            # let the pattern walk left across "of" and swallow a person's name.
            m_of = re.match(r"^([A-Z][\w'’\-]+(?:\s+[A-Z][\w'’\-]+){0,2})\s+of\s+(\S.*)$", nm)
            if m_of and not CORP_SUFFIX_TAIL.search(m_of.group(1)):
                nm = m_of.group(2)
            head = CORP_SUFFIX_TAIL.sub("", nm).strip(" .,&-")
            # Compare the deny-list against the suffix-stripped head as well as the
            # full string. "National Stock Exchange of India Limited" must match the
            # "national stock exchange" entry; otherwise the exchange is renamed,
            # which contradicts the documented decision to keep statutory bodies.
            head_core = re.sub(r"\b(of|the)\b", " ", _norm(head))
            head_core = re.sub(r"\s+", " ", head_core).replace(" india", "").strip()
            if (len(nm.split()) >= 2 and _norm(nm) not in DENY_TERMS
                    and head_core not in DENY_TERMS
                    and len(head) >= 3 and _norm(head) not in DENY_TERMS
                    and not re.fullmatch(r"(?i:the|a|an|our|its|this|of)?", head)):
                found.add(nm)
        return found

    def _ner_persons(self, text: str) -> list[str]:
        try:
            import spacy
        except ImportError:
            return []
        if self._nlp is None:
            # Preference order, best available wins. The held-out test showed this
            # matters: en_core_web_sm misses "Amara Chukwu" and "Beatriz Almeida"
            # where en_core_web_md tags both. The gazetteer recall floor means a
            # weaker model degrades *discovery* only, never coverage -- which is
            # what makes downgrading (or ONNX-quantising) a safe trade.
            for name in ("en_core_web_trf", "en_core_web_md", "en_core_web_sm"):
                try:
                    self._nlp = spacy.load(name, disable=["lemmatizer", "textcat"])
                    self.model_name = name
                    break
                except OSError:
                    continue
            if self._nlp is None:
                self.use_ner = False
                return []
        # Paragraph-aligned chunks. Two things matter here:
        #
        #  * Chunk SIZE is a memory lever, not a quality lever. A spaCy Doc holds
        #    tensors proportional to its length, so one 90k-char Doc cost ~750 MB
        #    of peak RSS. Entities never span 20k characters, so smaller chunks
        #    produce byte-identical entity sets at a fraction of the footprint.
        #  * Chunk BOUNDARIES must fall on paragraph breaks, so no entity is ever
        #    severed mid-span.
        clean = text.replace(PARA_SEP, "\n").replace(CELL_SEP, " | ")
        chunks: list[str] = []
        step = 20_000
        i = 0
        while i < len(clean):
            end = min(len(clean), i + step)
            if end < len(clean):
                nl = clean.rfind("\n", i + step // 2, end)
                if nl > i:
                    end = nl
            chunks.append(clean[i:end])
            i = end

        out: list[str] = []
        # n_process uses the spare cores when there are enough chunks to amortise
        # the fork cost; below that the overhead dominates.
        n_proc = 1
        if self.n_process > 1 and len(chunks) >= self.n_process * 2:
            n_proc = self.n_process
        for doc in self._nlp.pipe(chunks, batch_size=8, n_process=n_proc):
            out.extend(e.text for e in doc.ents if e.label_ == "PERSON")
        return out


# ------------------------------------------------------------------ gazetteer

class GazetteerRecognizer:
    """Exact multi-pattern matcher. Propagates discovered identities everywhere.

    Uses a single compiled alternation ordered longest-first, which gives leftmost-
    longest semantics in one pass over the plane -- the same asymptotics as
    Aho-Corasick without the extra dependency, at these list sizes.
    """

    version = "v2"

    def __init__(self, terms: Iterable[str], pii_class: PIIClass, conf: float,
                 tag: str):
        self.pii_class = pii_class
        self.conf = conf
        self.tag = tag
        self.terms = sorted({t for t in terms if t.strip()}, key=len, reverse=True)
        # Case-insensitive: one gazetteer entry then covers "Kushal Subbayya Hegde",
        # "KUSHAL SUBBAYYA HEGDE" and any other casing. The surrogate factory
        # re-applies the original casing, so the output stays visually faithful.
        # Whitespace between tokens is matched flexibly (\s+), so a name broken by
        # a tab, line break or double space still matches a single gazetteer entry.
        # Defence in depth alongside the ingest-side layout fix.
        def _flex(term: str) -> str:
            return r"\s+".join(re.escape(p) for p in term.split())

        self._re = (
            re.compile(r"(?<![A-Za-z0-9])(?:"
                       + "|".join(_flex(t) for t in self.terms)
                       + r")(?![A-Za-z0-9])", re.IGNORECASE)
            if self.terms else None
        )

    def scan(self, plane: TextPlane) -> Iterable[RawSpan]:
        if self._re is None:
            return
        name = f"gazetteer.{self.tag}.{self.version}"
        # Exact known-entity matching runs on the soft view: relaxing paragraph
        # boundaries cannot invent an entity that is not already in the gazetteer,
        # so this is safe in a way that relaxing *pattern* matching would not be.
        for m in self._re.finditer(plane.soft_text):
            yield RawSpan(m.start(), m.end(), m.group(0), self.pii_class,
                          self.conf, name, {"source": self.tag})


# ------------------------------------------------------------------- address

_STATES = (
    "Maharashtra|Madhya Pradesh|Karnataka|Gujarat|Tamil Nadu|Telangana|Kerala|"
    "Rajasthan|Uttar Pradesh|West Bengal|Delhi|Haryana|Punjab|Bihar|Odisha|"
    "Andhra Pradesh|Assam|Jharkhand|Chhattisgarh|Uttarakhand|Goa|Himachal Pradesh"
)


class AddressRecognizer:
    """Anchored right-to-left expansion.

    No off-the-shelf NER reliably spans a 145-character Indian address such as
    "S. no. 245/ 104, Pushpakamal, Deccan Gymkhana Society, lane no. 3 Prabhat
    Road, opposite PYC basketball court, Deccan Gymkhana, Pune - 411 004
    Maharashtra, India". But the *terminal* is highly regular: PIN, state, India.
    So anchor on the terminal and expand leftwards across comma-delimited chunks.
    """

    pii_class = PIIClass.ADDRESS
    version = "v3"
    MAX_LEN = 320

    _COUNTRIES = (r"India|United Kingdom|United States|USA|U\.S\.A\.|Canada|"
                  r"Australia|Germany|France|Singapore|Poland|Netherlands|Norway|Sweden")
    _ANCHOR = re.compile(
        # Indian PIN + optional state + optional country ...
        rf"\b[1-9]\d{{2}}\s?\d{{3}}\b[\s,\-–]*(?:{_STATES})?[\s,\-–]*(?:India)?"
        # ... or a UK postcode, US ZIP or generic postal token followed by a country
        rf"|\b[A-Z]{{1,2}}\d{{1,2}}[A-Z]?\s?\d[A-Z]{{2}}\b[\s,\-–]*(?:{_COUNTRIES})?"
        rf"|\b\d{{5}}(?:-\d{{4}})?\b[\s,\-–]*(?:{_COUNTRIES})"
        rf"|,\s*(?:{_COUNTRIES})\b",
    )
    _STOPWORDS = re.compile(
        r"\b(?:Address|Registered Office|Corporate Office|Telephone|Tel|E-?mail|"
        r"Website|Contact Person|Designation|DIN|Director|situated at|located at|"
        r"having its|residing at|office at|Registration number|registration no\.?|"
        r"bearing|Corporate Identity Number|CIN|SEBI Registration|"
        r"Company registration number)\s*:?\s*", re.I)
    # Hard barriers for running prose. Without these the left walk crosses a whole
    # sentence: "Complaint from Ingrid Halvorsen, 902 Meridian Row, ..." became one
    # ADDRESS span, which then knocked out the PERSON and EMAIL spans inside it.
    _PROSE_BARRIER = re.compile(
        r"(?<=[a-z]{3})[.!?;]\s+(?=[A-Z])"  # sentence end, not an abbreviation
        r"|\)\s+"                          # closing paren
        r"|[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+"   # an email address
        r"|(?:https?://|www\.)\S+"         # a URL
        r"|\+\s?\d[\d\s\-().]{6,}"       # a phone number
        r"|\b(?:at|from|to|near|of)\s+(?=\d|[A-Z])")
    MAX_CHUNKS = 8                          # address components are comma-delimited

    def scan(self, plane: TextPlane) -> Iterable[RawSpan]:
        text = plane.soft_text
        name = f"address.structural.{self.version}"
        for m in self._ANCHOR.finditer(text):
            end = m.end()
            while end > m.start() and text[end - 1] in " ,-–\t":
                end -= 1
            lo = max(0, end - self.MAX_LEN)
            window = text[lo:m.start()]
            # Hard barriers: paragraph/cell edges and label keywords.
            barrier = window.rfind(CELL_SEP)
            for sm in self._STOPWORDS.finditer(window):
                barrier = max(barrier, sm.end() - 1)
            for pm in self._PROSE_BARRIER.finditer(window):
                barrier = max(barrier, pm.end() - 1)
            # Expand left to the barrier, then trim punctuation off both ends while
            # tracking the offset explicitly. (The previous version recomputed the
            # start with index arithmetic and a text.index() re-search, which could
            # land mid-word: "Building No 3" became "g No 3".)
            start = lo + barrier + 1
            while start < end and text[start] in " ,;-–\t":
                start += 1
            while end > start and text[end - 1] in " ,;-–\t":
                end -= 1
            # Never begin inside a word.
            while start > 0 and text[start - 1].isalnum() and text[start].isalnum():
                start -= 1
            # Drop a leading preposition: "...Registered Office at 11/3, ..." should
            # yield the address, not "at 11/3, ...".
            m_prep = re.match(r"(?i:at|in|of|to|from|near|opposite)\s+", text[start:end])
            if m_prep:
                start += m_prep.end()
            frag = text[start:end]
            if len(frag) < 18:
                continue
            if frag.count(",") > self.MAX_CHUNKS:
                continue
            # An address needs a locality component, not just "411 004 India".
            if not re.search(r"[A-Za-z]{3,}", frag[:-10] or frag):
                continue
            digits = sum(c.isdigit() for c in frag)
            conf = 0.86 if re.search(r"\d", frag[:40]) else 0.74
            if "India" in frag[-30:]:
                conf += 0.06
            yield RawSpan(start, start + len(frag), frag, self.pii_class,
                          min(conf, 0.97), name,
                          {"anchor": m.group(0).strip(), "digits": digits})


_ROMAN = re.compile(r"[ivxlcdm]+")


class ResidualTokenRecognizer:
    """Defence in depth: catch distinctive tokens of a known identity that survive
    outside any full-entity match.

    Real cases in this corpus: "Rajesh Branch" and "Rohit Branch" are *defined
    terms* for family branches, so they are deny-listed as organisation names --
    which leaves the promoters' given names visible in plain text. Likewise
    "Waterloo" appears bare after "Waterloo Industrial Park ... Private Limited"
    has been replaced elsewhere.

    Redacting the full entity is not enough when a fragment of it is itself
    identifying. This pass runs at low confidence and low priority, so full-entity
    spans always win arbitration and it only acts on what is left over.
    """

    pii_class = PIIClass.PERSON
    version = "v1"

    # Tokens too generic to be identifying on their own.
    GENERIC = {
        "limited", "private", "trust", "family", "bank", "india", "indian",
        "company", "services", "capital", "securities", "wealth", "management",
        "international", "industrial", "park", "group", "holdings", "financial",
        "investment", "office", "road", "street", "marg", "nagar", "house",
        "tower", "floor", "wing", "block", "centre", "center", "society",
        "maharashtra", "pune", "mumbai", "delhi", "bhopal", "village", "taluka",
        "district", "state", "branch", "motors", "infra", "logistics", "project",
        "management", "solutions", "industries", "ratings", "analytics",
        "advisory", "research", "chartered", "accountants", "business",
    }

    def __init__(self, identities: dict[str, set[str]], common: set[str]):
        self.tokens: dict[str, str] = {}
        for kind, names in identities.items():
            for name in names:
                for tok in re.split(r"[\s./,\-]+", name):
                    t = tok.strip(".,;:'’").lower()
                    # Distinctive all-caps acronyms are admitted at >=3 characters.
                    # "KSH International Chakan Internal Kamgar Sangathna" is a
                    # labour union: it embeds the issuer's name but carries no legal
                    # suffix, so the organisation harvester never sees it, and a
                    # 5-character floor lets "KSH" through untouched. Statutory
                    # acronyms (SEBI, BSE, NSE) are already on the deny-list.
                    min_len = 3 if (tok.isupper() and len(tok) >= 3) else 5
                    if (len(t) >= min_len and t.isalpha()
                            and not _ROMAN.fullmatch(t)
                            and t not in self.GENERIC
                            and t not in common and t not in DENY_TERMS):
                        self.tokens.setdefault(t, kind)
        self._re = (
            re.compile(r"(?<![A-Za-z0-9])(?:"
                       + "|".join(re.escape(t) for t in
                                  sorted(self.tokens, key=len, reverse=True))
                       + r")(?![A-Za-z0-9])", re.IGNORECASE)
            if self.tokens else None)

    def scan(self, plane: TextPlane) -> Iterable[RawSpan]:
        if self._re is None:
            return
        for m in self._re.finditer(plane.soft_text):
            kind = self.tokens.get(m.group(0).lower(), "person")
            yield RawSpan(m.start(), m.end(), m.group(0),
                          PIIClass.ORG if kind == "org" else PIIClass.PERSON,
                          0.62, f"residual.{kind}.{self.version}",
                          {"residual_token": True})
