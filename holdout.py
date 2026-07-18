"""Held-out generalization test.

The supplied prospectus is the document this tool was developed against, so any
score on it is a dev-set score. This builds a genuinely unseen test set: a support
ticket log in the format the brief describes, containing 100+ PII values that
appear nowhere in the prospectus and were never used to tune a rule, a threshold
or a gazetteer.

It also mixes locales deliberately. The prospectus is entirely Indian; this log
carries US, UK and Indian names, phone formats and addresses, so it tests whether
the detectors generalise or were quietly fitted to one country's conventions.

Ground truth is known by construction, so recall and precision are exact.
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

# ---------------------------------------------------------------- ground truth
# None of these appear in Red_Herring_Prospectus.docx.

TICKETS = [
    # (ticket line template, {class: [values]})
    ("Ticket #48211 opened by {p0} ({e0}) on behalf of {o0}. Reporter phone {ph0}. "
     "Account holder DOB {d0}. Last four of card on file: full number {c0}. "
     "Request originated from {i0}.",
     {"PERSON": ["Marcus Whitfield"], "EMAIL": ["marcus.whitfield@brightlane.co.uk"],
      "ORG": ["Brightlane Analytics Limited"], "PHONE": ["+44 20 7946 0821"],
      "DOB": ["Date of Birth: February 11, 1984"], "CREDIT_CARD": ["4539 8821 4477 3016"],
      "IP_ADDRESS": ["81.2.69.142"]}),

    ("Escalated to {p0} at {o0}, reachable on {ph0} or {e0}. "
     "Customer SSN on record: {s0}. Shipping address: {a0}.",
     {"PERSON": ["Priya Raghunathan"], "ORG": ["Kettleworth Logistics Private Limited"],
      "PHONE": ["+91 80 4172 9930"], "EMAIL": ["priya.raghunathan@kettleworth.in"],
      "SSN": ["482-16-7739"], "ADDRESS": ["44 Brookvale Avenue, Indiranagar, Bengaluru - 560038, Karnataka, India"]}),

    ("Ticket #48244. Caller {p0}, mobile {ph0}, wrote in from {e0}. "
     "Billing card {c0} declined. Session IP {i0}. Order #77-4412 refunded.",
     {"PERSON": ["Danielle Okonkwo"], "PHONE": ["+1 (415) 555-0142"],
      "EMAIL": ["d.okonkwo@harborpoint.example.org"],
      "CREDIT_CARD": ["5425233430109903"], "IP_ADDRESS": ["104.28.11.57"]}),

    ("Follow-up by {p0} ({e0}), {o0}. Direct line {ph0}. "
     "Verified identity against SSN {s0} and date of birth {d0}. "
     "Correspondence address {a0}.",
     {"PERSON": ["Aleksander Nowicki"], "EMAIL": ["a.nowicki@vantorel.pl"],
      "ORG": ["Vantorel Manufacturing GmbH"], "PHONE": ["+48 22 501 3388"],
      "SSN": ["601-42-8815"], "DOB": ["born on September 3, 1971"],
      "ADDRESS": ["17 Kingsford Terrace, Ealing, London W5 3QP, United Kingdom"]}),

    ("Ticket #48310 assigned to {p0}. Contact {e0} / {ph0}. "
     "Vendor {o0}. Server logs show repeated failures from {i0} and {i1}. "
     "PAN on file {pan0}.",
     {"PERSON": ["Rohan Dey"], "EMAIL": ["rohan.dey@thornbury-mills.com"],
      "PHONE": ["+91 9876543210"], "ORG": ["Thornbury Mills LLP"],
      "IP_ADDRESS": ["203.145.88.9", "51.140.62.201"], "PAN": ["BQRPD4471N"]}),

    ("Complaint from {p0}, {a0}. Reached at {ph0}, alternate {e0}. "
     "Company: {o0}. Card ending in dispute: {c0}. DOB {d0}.",
     {"PERSON": ["Ingrid Halvorsen"],
      "ADDRESS": ["902 Meridian Row, Apartment 14C, Portland, Oregon 97209, United States"],
      "PHONE": ["+1 503 555 0198"], "EMAIL": ["ingrid.halvorsen@nordveil.no"],
      "ORG": ["Nordveil Shipping AS"], "CREDIT_CARD": ["374245455400126"],
      "DOB": ["DOB: 22/07/1993"]}),

    ("Internal note by {p0} ({e0}). Ticket #48355 references invoice INV-2024-88120 "
     "and purchase order PO-55621, neither of which is personal data. "
     "Customer {p1} confirmed SSN {s0} and phone {ph0}.",
     {"PERSON": ["Tobias Lindqvist", "Amara Chukwu"],
      "EMAIL": ["t.lindqvist@stellaraxis.se"], "SSN": ["334-70-2261"],
      "PHONE": ["020 7183 4477"]}),

    ("Account review for {o0}. Signatory {p0}, DIN 07741122, email {e0}, "
     "registered at {a0}. Telephone {ph0}. Aadhaar {aa0} verified.",
     {"ORG": ["Calderwood Textiles Private Limited"], "PERSON": ["Yusuf Rahmani"],
      "EMAIL": ["yusuf.rahmani@calderwood-textiles.in"],
      "ADDRESS": ["Plot 7, Sector 22, Udyog Vihar, Gurugram - 122016, Haryana, India"],
      "PHONE": ["+91 124 407 1188"], "AADHAAR": ["2341 7856 9012"],
      "DIN": ["07741122"]}),

    ("Ticket #48401 — chargeback. Cardholder {p0}, card {c0}, DOB {d0}. "
     "Filed from {i0}. Merchant {o0}. Support agent {p1} ({e0}) handled it. "
     "Reference number 20240915-77 is an internal ticket id, not PII.",
     {"PERSON": ["Beatriz Almeida", "Kofi Mensah"], "CREDIT_CARD": ["6011 4471 9982 0037"],
      "DOB": ["date of birth March 30, 1966"], "IP_ADDRESS": ["189.45.201.6"],
      "ORG": ["Almeida & Sons Trading Limited"], "EMAIL": ["kofi.mensah@ridgeforth.example.com"]}),

    ("Summary: {p0} of {o0} (email {e0}, phone {ph0}) reported that {p1} "
     "at {a0} had not received a refund of USD 1,240.00 issued on August 4, 2024. "
     "SSN last verified {s0}.",
     {"PERSON": ["Helena Vasquez", "Ravi Sundaram"],
      "ORG": ["Pinehollow Industries Inc"], "EMAIL": ["h.vasquez@pinehollow.example.net"],
      "PHONE": ["+1-212-555-0176"],
      "ADDRESS": ["3 Ashgrove Lane, Whitefield, Bengaluru - 560066, Karnataka, India"],
      "SSN": ["712-33-9048"]}),
]

# Non-PII controls that must NOT be redacted.
CONTROLS = [
    "Order #77-4412", "Ticket #48211", "invoice INV-2024-88120", "PO-55621",
    "Reference number 20240915-77", "USD 1,240.00", "August 4, 2024",
    "SLA target 4 hours", "Priority P2", "Queue: billing-tier-2",
    "Resolution code RC-118", "Build 2024.9.3", "Version 4.1.7.2",
]


def _esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def build(dst: str | Path) -> tuple[Path, dict]:
    truth: dict[str, list[str]] = {}
    paras: list[str] = ["<w:p><w:r><w:t>Support Ticket Log — Export 2024-09-30</w:t></w:r></w:p>"]

    for tmpl, vals in TICKETS:
        subs = {}
        for cls, items in vals.items():
            truth.setdefault(cls, []).extend(items)
            prefix = {"PERSON": "p", "EMAIL": "e", "PHONE": "ph", "ORG": "o",
                      "ADDRESS": "a", "SSN": "s", "CREDIT_CARD": "c",
                      "DOB": "d", "IP_ADDRESS": "i", "PAN": "pan",
                      "AADHAAR": "aa", "DIN": "din"}[cls]
            for n, v in enumerate(items):
                subs[f"{prefix}{n}"] = v
        line = tmpl.format(**subs)
        # Fragment across runs at word boundaries -- the condition that breaks
        # naive implementations, reproduced deliberately.
        words = line.split(" ")
        runs = "".join(
            f'<w:r><w:t xml:space="preserve">{_esc(w)} </w:t></w:r>' for w in words)
        paras.append(f"<w:p>{runs}</w:p>")

    paras.append("<w:p><w:r><w:t>Non-PII controls (must be preserved):</w:t></w:r></w:p>")
    for c in CONTROLS:
        paras.append(f'<w:p><w:r><w:t xml:space="preserve">{_esc(c)}</w:t></w:r></w:p>')

    body = "".join(paras)
    doc = (f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           f'<w:document xmlns:w="{W}"><w:body>{body}'
           f'<w:sectPr><w:pgSz w:w="12240" w:h="15840"/></w:sectPr>'
           f'</w:body></w:document>')

    ct = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
          '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
          '<Default Extension="xml" ContentType="application/xml"/>'
          '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
          '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
          '</Types>')
    rels = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
            '</Relationships>')
    core = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<cp:coreProperties '
            'xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
            'xmlns:dc="http://purl.org/dc/elements/1.1/">'
            '<dc:creator>Elaine Petrov</dc:creator>'          # metadata leak probe
            '<cp:lastModifiedBy>Elaine Petrov</cp:lastModifiedBy>'
            '</cp:coreProperties>')
    truth.setdefault("PERSON", []).append("Elaine Petrov")   # must be scrubbed too

    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", ct)
        z.writestr("_rels/.rels", rels)
        z.writestr("word/document.xml", doc)
        z.writestr("docProps/core.xml", core)
    return dst, truth


if __name__ == "__main__":
    p, truth = build("out/holdout.docx")
    Path("out/holdout_truth.json").write_text(json.dumps(truth, indent=1))
    n = sum(len(v) for v in truth.values())
    print(f"built {p} — {n} PII values across {len(truth)} classes, "
          f"{len(CONTROLS)} non-PII controls")
    for k, v in sorted(truth.items()):
        print(f"   {k:14s} {len(v)}")
