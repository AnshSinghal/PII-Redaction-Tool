"""Test suite. Each test maps to a gate in the development plan.

The philosophy: test invariants, not outputs. "The redacted file looks right" is
not a test; "reassembling the document from the coordinate map reproduces the
source byte-for-byte" is.
"""

from __future__ import annotations

import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from redactor.arbitrate import Arbiter, Policy, assert_disjoint  # noqa: E402
from redactor.core import PIIClass, RawSpan  # noqa: E402
from redactor.evaluate import build_canary, canary_items, evaluate_canary  # noqa: E402
from redactor.ingest import DocxIngestor, reassemble  # noqa: E402
from redactor.pipeline import Pipeline, leak_probes  # noqa: E402
from redactor.resolve import damerau_levenshtein, domain_label, person_key  # noqa: E402
from redactor.validators import (  # noqa: E402
    luhn, luhn_checkdigit, valid_card, valid_cin, valid_ipv4, valid_pan,
    valid_ssn, verhoeff, verhoeff_checksum,
)
from redactor.verify import check, selftest  # noqa: E402
from redactor.writeback import structural_parity  # noqa: E402

DOC = Path("/mnt/user-data/uploads/Red_Herring_Prospectus.docx")
POLICY = Path(__file__).resolve().parent.parent / "policy" / "default.yaml"
KEY = b"demo-key-not-for-production-use-0001"


@pytest.fixture(scope="session")
def pkg():
    return DocxIngestor().load(DOC)


@pytest.fixture(scope="session")
def run(tmp_path_factory):
    out = tmp_path_factory.mktemp("o") / "redacted.docx"
    pipe = Pipeline(Policy.load(POLICY), KEY, use_ner=False)
    return pipe.run(DOC, out), out


# ------------------------------------------------------------------ G1 ingest

def test_g1_1_roundtrip_bijection(pkg):
    """The coordinate map must reproduce every part's text exactly."""
    rebuilt = reassemble(pkg)
    with zipfile.ZipFile(DOC) as z:
        for part, text in rebuilt.items():
            raw = z.read(part).decode("utf-8")
            orig = "".join(
                m.group(1) for m in re.finditer(
                    r"<w:(?:t|delText|instrText)(?:\s[^>]*)?>(.*?)"
                    r"</w:(?:t|delText|instrText)>", raw, re.S))
            for a, b in (("&amp;", "&"), ("&lt;", "<"), ("&gt;", ">"),
                         ("&quot;", '"'), ("&apos;", "'")):
                orig = orig.replace(a, b)
            assert orig == text, f"round-trip mismatch in {part}"


def test_g1_2_all_parts_enumerated(pkg):
    assert pkg.stats["parts_total"] == 168
    assert pkg.stats["parts_scanned"] >= 149  # 1 body + 75 headers + 74 footers


def test_g1_3_split_entities_are_findable(pkg):
    """The measured failure mode: naive run-local search misses most occurrences."""
    plane = pkg.plane
    name = "Kushal Subbayya Hegde"
    total = plane.soft_text.count(name)
    assert total >= 20
    split = sum(1 for m in re.finditer(re.escape(name), plane.text)
                if len(plane.span_runs(m.start(), m.end())) > 1)
    assert split >= 15, "expected most occurrences to span multiple runs"


def test_g1_4_table_header_context(pkg):
    """The mechanism that turns a 50%-precision DIN rule into a usable one."""
    i = pkg.plane.text.find("00135070")
    assert i > 0
    assert (pkg.plane.table_header_for(i) or "").upper() == "DIN"


def test_g1_5_instrtext_is_read(pkg):
    """117 HYPERLINK field codes hold mailto: addresses invisible to <w:t>."""
    assert "mailto:" in pkg.plane.text


def test_g1_6_layout_elements_emit_whitespace(pkg):
    """<w:tab/> renders as whitespace; omitting it fuses adjacent runs and the
    entity silently survives redaction."""
    assert "\t" in pkg.plane.text


# -------------------------------------------------------------- G2 validators

@pytest.mark.parametrize("n", ["4111111111111111", "5555555555554444",
                               "378282246310005", "6011111111111117"])
def test_g2_luhn_accepts_valid(n):
    assert luhn(n) and valid_card(n)


@pytest.mark.parametrize("n", ["4111111111111112", "5555555555554443"])
def test_g2_luhn_rejects_mutated(n):
    assert not luhn(n)


def test_g2_luhn_checkdigit_roundtrip():
    for pre in ("411111111111111", "55555555555544", "37828224631000"):
        assert luhn(pre + luhn_checkdigit(pre))


def test_g2_verhoeff_roundtrip():
    for base in ("23456789012", "98765432109", "20000000000"):
        assert verhoeff(base + verhoeff_checksum(base))


def test_g2_verhoeff_rejects_single_digit_error():
    good = "234567890124"
    good = good[:11] + verhoeff_checksum(good[:11])
    assert verhoeff(good)
    bad = good[:3] + str((int(good[3]) + 1) % 10) + good[4:]
    assert not verhoeff(bad)


@pytest.mark.parametrize("s,ok", [("078-05-1120", True), ("000-12-3456", False),
                                  ("666-12-3456", False), ("912-34-5678", False),
                                  ("123-00-4567", False), ("123-45-0000", False)])
def test_g2_ssn_structural(s, ok):
    assert valid_ssn(s) is ok


@pytest.mark.parametrize("s,ok", [("203.0.113.7", True), ("999.1.1.1", False),
                                  ("256.0.0.1", False), ("1.2.3", False)])
def test_g2_ipv4(s, ok):
    assert valid_ipv4(s)[0] is ok


def test_g2_cin_accepts_roc_code_not_in_state_lists():
    """Regression: CIN chars 3-4 are the RoC code. "PN" (Pune) is absent from
    every ISO state-code list, and constraining that field produced a false
    negative on the issuer's own corporate identity number."""
    assert valid_cin("U28129PN1979PLC141032")
    assert valid_cin("L65920MH1994PLC080618")
    assert not valid_cin("U28129PN1979XXX141032")   # invalid company class


def test_g2_pan():
    assert valid_pan("ABCPD1234E")
    assert not valid_pan("ABCXD1234E")   # 4th char not a valid holder type


# ------------------------------------------------------------ G3 arbitration

def test_g3_1_decisions_are_disjoint(run):
    res, _ = run
    assert_disjoint(res.decisions)


def test_g3_2_email_beats_nested_person_and_org():
    """Acting on all three claims yields corrupt output like john.doe@[ORG]e.com."""
    pol = Policy.load(POLICY)
    spans = [
        RawSpan(0, 29, "siddharth.jadhav@hdfcbank.com", PIIClass.EMAIL, 0.97,
                "email.v3", {"validator": "rfc"}),
        RawSpan(0, 16, "siddharth.jadhav", PIIClass.PERSON, 0.80, "ner"),
        RawSpan(17, 25, "hdfcbank", PIIClass.ORG, 0.70, "ner"),
    ]

    class _P:
        text = "siddharth.jadhav@hdfcbank.com"
        soft_text = text

        def left_context(self, *a, **k):
            return ""

        def table_header_for(self, *a, **k):
            return None

    out = Arbiter(pol).run(spans, _P())
    reds = [d for d in out if d.action == "REDACT"]
    assert len(reds) == 1 and reds[0].span.pii_class is PIIClass.EMAIL


def test_g3_3_allowlist_protects_document_furniture(run):
    """276 corporate dates, 146 currency amounts and 99 page refs must survive."""
    res, _ = run
    redacted = {d.span.text for d in res.decisions if d.action == "REDACT"}
    for keep in ("on page 243", "on page 250"):
        assert not any(keep in r for r in redacted)


# ---------------------------------------------------------- G4 surrogates

def test_g4_1_determinism(tmp_path):
    pipe = Pipeline(Policy.load(POLICY), KEY, use_ner=False)
    a, b = tmp_path / "a.docx", tmp_path / "b.docx"
    pipe.run(DOC, a)
    pipe.run(DOC, b)
    with zipfile.ZipFile(a) as za, zipfile.ZipFile(b) as zb:
        assert za.read("word/document.xml") == zb.read("word/document.xml")


def test_g4_2_injective_no_identity_merges(run):
    """Two different people must never share a pseudonym: that fabricates a
    relationship which never existed."""
    res, _ = run
    mapping: dict[str, set[str]] = {}
    for d in res.decisions:
        if d.action == "REDACT" and d.identity_key and d.surrogate:
            mapping.setdefault(d.surrogate, set()).add(d.identity_key)
    collisions = {k: v for k, v in mapping.items()
                  if len(v) > 1 and all(x.startswith("person:") for x in v)}
    assert not collisions, f"surrogate collisions merge identities: {collisions}"


def test_g4_3_consistency_one_identity_one_surrogate(run):
    res, _ = run
    per_identity: dict[str, set[str]] = {}
    for d in res.decisions:
        if (d.action == "REDACT" and d.identity_key
                and d.span.pii_class is PIIClass.PERSON
                and not d.span.text.isupper()):
            per_identity.setdefault(d.identity_key, set()).add(d.surrogate)
    bad = {k: v for k, v in per_identity.items() if len(v) > 1}
    assert not bad, f"identity received multiple surrogates: {bad}"


def test_g4_4_format_preserving(run):
    res, _ = run
    for d in res.decisions:
        if d.action != "REDACT" or not d.surrogate:
            continue
        if d.span.pii_class is PIIClass.PHONE:
            orig = sum(c.isdigit() for c in d.span.text)
            new = sum(c.isdigit() for c in d.surrogate)
            assert orig == new, f"phone digit count changed: {d.span.text!r}"
        if d.span.pii_class is PIIClass.CIN:
            assert valid_cin(d.surrogate), f"invalid CIN surrogate {d.surrogate!r}"


def test_g4_5_synthetic_values_use_reserved_ranges():
    from redactor.surrogates import HMACRandom, SurrogateFactory
    f = SurrogateFactory(KEY, {})
    r = HMACRandom(KEY, "x", "SSN")
    for i in range(50):
        ssn = f._gen_ssn("123-45-6789", f"id{i}", HMACRandom(KEY, f"id{i}", "SSN"))
        assert int(ssn[:3]) >= 900, "SSN surrogate must use the unassigned 900 block"
        ip = f._gen_ip_address("8.8.8.8", f"id{i}", HMACRandom(KEY, f"id{i}", "IP"))
        assert valid_ipv4(ip)[1] == "documentation", "IP must be RFC 5737"
        card = f._gen_credit_card("4111111111111111", f"id{i}",
                                  HMACRandom(KEY, f"id{i}", "CARD"))
        assert luhn(card), "card surrogate must satisfy Luhn"


def test_g4_6_crossmodal_typo_domain_links():
    """The source contains kshinterantional.com -- a transposition of the real
    domain. Exact matching misses it and the address survives redaction."""
    assert damerau_levenshtein("kshinterantional", "kshinternational") <= 2
    assert domain_label("www.kshinternational.com") == "kshinternational"
    assert domain_label("https://in.mpms.mufg.com/x") == "mufg"


def test_g4_7_person_key_merges_variants_not_relatives():
    assert person_key("Kushal Subbayya Hegde") == person_key("Kushal Hegde")
    assert person_key("KushalSubbayya Hegde") == person_key("Kushal Subbayya Hegde")
    assert person_key("Rohit Kushal Hegde") != person_key("Kushal Subbayya Hegde")
    assert person_key("Pushpa Kushal Hegde") != person_key("Rajesh Kushal Hegde")


# ------------------------------------------------------------- G5 fidelity

def test_g5_structural_parity(run):
    _, out = run
    for k, v in structural_parity(DOC, out).items():
        assert v["delta"] == 0, f"{k} changed: {v}"


def test_g5_metadata_scrubbed(run):
    _, out = run
    with zipfile.ZipFile(out) as z:
        core = z.read("docProps/core.xml").decode()
    assert not re.search(r"<dc:creator>[^<]+</dc:creator>", core)


def test_g5_deterministic_archive_timestamps(run):
    _, out = run
    with zipfile.ZipFile(out) as z:
        assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in z.infolist())


# ----------------------------------------------------------------- G8 leaks

def test_g8_1_no_exact_leaks(run):
    res, out = run
    rep = check(out, leak_probes(res))
    assert not rep.leaks, f"{len(rep.leaks)} exact leaks: {rep.leaks[:5]}"


def test_g8_2_verifier_selftest(run):
    """A verifier that never fails is decoration."""
    _, out = run
    assert selftest(out, "Kushal Subbayya Hegde")


def test_g8_3_idempotent(run, tmp_path):
    _, out = run
    twice = tmp_path / "twice.docx"
    Pipeline(Policy.load(POLICY), KEY, use_ner=False).run(out, twice)
    with zipfile.ZipFile(out) as a, zipfile.ZipFile(twice) as b:
        ta = re.sub(r"<[^>]+>", "", a.read("word/document.xml").decode())
        tb = re.sub(r"<[^>]+>", "", b.read("word/document.xml").decode())
    assert ta == tb, "redact(redact(x)) != redact(x)"


# ------------------------------------------------------------- G6/G7 canary

def test_g6_canary_covers_zero_support_classes(tmp_path):
    """SSN, credit card, IPv4 and DOB occur zero times in the source. Recall on
    them is undefined, not 100%, so support is manufactured explicitly."""
    can = tmp_path / "canary.docx"
    man = build_canary(DOC, can)
    classes = {m["class"] for m in man}
    assert {"SSN", "CREDIT_CARD", "IP_ADDRESS", "DOB", "PAN"} <= classes
    assert sum(1 for m in man if not m["is_positive"]) >= 30, "decoys required"
    assert sum(1 for m in man if m["fragmented"]) / len(man) >= 0.30


def test_g7_canary_recall_and_precision(tmp_path):
    can = tmp_path / "canary.docx"
    man = build_canary(DOC, can)
    res = Pipeline(Policy.load(POLICY), KEY, use_ner=False).run(can, dry_run=True)
    rep = evaluate_canary(res.decisions, res.pkg.plane.text, man)
    for cls in ("SSN", "CREDIT_CARD", "IP_ADDRESS", "DOB", "PAN"):
        m = rep.per_class[cls]
        assert m.recall == 1.0, f"{cls} recall {m.recall}"
        assert m.precision == 1.0, f"{cls} precision {m.precision} (decoys leaked)"


# ------------------------------------------------------ hard-negative controls

def test_hard_negatives_not_redacted(run):
    """The measured traps: 8-digit phone fragments and registration numbers that
    look like DINs and PIN codes."""
    res, _ = run
    red = {d.span.text.strip() for d in res.decisions if d.action == "REDACT"}
    for trap in ("20220803", "141032", "140388"):
        assert trap not in red, f"{trap} is not PII and must not be redacted"
    din = {d.span.text for d in res.decisions
           if d.action == "REDACT" and d.span.pii_class is PIIClass.DIN}
    assert len(din) == 8, f"expected exactly 8 DINs, got {len(din)}: {din}"
    for phone_fragment in ("30752929", "45053237", "40094400", "68052182"):
        assert phone_fragment not in din


# ------------------------------- independent probe regression (the gap this closes)

# `leak_probes()` builds its probe list from what the system ITSELF detected, so it
# can only catch write-back failures — never detection failures. An address the
# recognizer never proposed can never become a probe, and therefore never be
# reported as a leak. Three director addresses survived redaction for exactly that
# reason, and the automated gate reported PASS on every run.
#
# These probes are written by hand from the source document and are independent of
# the detector's own output. Any value here that survives is a real disclosure.
INDEPENDENT_PROBES = {
    # residential addresses of the eight directors, from the General Information table
    "S. no. 245/ 104, Pushpakamal": "ADDRESS",
    "12 Buena Monte": "ADDRESS",
    "Pushpakamal Apartment, Flat – 1": "ADDRESS",
    "Pratik Bunglow, Senapati Bapat Road": "ADDRESS",
    "602, Gopalkrupa Apartment": "ADDRESS",
    "A-259, JK Road, Minal Residency": "ADDRESS",
    "A29, Abhimanshree Society": "ADDRESS",
    # registered and corporate offices
    "11/3, 11/4 and 11/5, Village Birdewadi": "ADDRESS",
    "201, Tower 2, Montreal Business Centre": "ADDRESS",
    # a person, an org, a contact and an identifier, as cross-checks
    "Kushal Subbayya Hegde": "PERSON",
    "Sarthak Malvadkar": "PERSON",
    "KSH International Limited": "ORG",
    "cs.connect@kshinternational.com": "EMAIL",
    "www.kshinternational.com": "URL",
    "U28129PN1979PLC141032": "CIN",
    "00135070": "DIN",
}


def test_no_leaks_against_hand_written_probes(run):
    """The probes here were written from the source, not derived from detections."""
    _, out = run
    rep = check(out, INDEPENDENT_PROBES)
    assert not rep.leaks, (
        f"{len(rep.leaks)} known values survived redaction: "
        f"{[l.value for l in rep.leaks]}")


def test_every_director_address_is_detected(pkg):
    """Regression for three specific defects, each of which silently truncated an
    address span to its tail and left the house number and building name exposed:

      * `[.!?;)]\\s+` treated the period in "S. no. 245" as a sentence end
      * the stopword `Tel` matched inside "behind Sahara Hotel"
      * an address wrapped across several <w:p> inside one table cell was cut at
        the paragraph sentinel
    """
    from redactor.rec_entities import AddressRecognizer

    spans = list(AddressRecognizer().scan(pkg.plane))
    text = pkg.plane.soft_text
    for probe in ("S. no. 245/ 104, Pushpakamal",
                  "Pratik Bunglow, Senapati Bapat Road",
                  "11/3, 11/4 and 11/5, Village Birdewadi"):
        i = text.find(probe)
        assert i >= 0, f"probe not present in plane: {probe!r}"
        assert any(s.start <= i < s.end for s in spans), \
            f"no ADDRESS span covers the start of {probe!r}"
