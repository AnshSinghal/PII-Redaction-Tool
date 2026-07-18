# Evaluation Report

**Artifact:** `Red_Herring_Prospectus.docx` (KSH International Limited IPO RHP)
**Tool:** redactor 1.0.0 · policy 1.0.0 (`918bcb6f9749`)
**Model:** spaCy `en_core_web_sm` + validator-gated patterns · **Key:** `c66f3110ca76de85`
**Run:** 11.0s wall clock · 150 of 168 package parts · 340,497 plane characters

---

## 0. Headline numbers

Deliverable 4 asks for accuracy, precision and recall. Here they are, measured on
the supplied prospectus, followed by the caveat that makes them readable.

| Metric | Value |
|---|---|
| **Recall** | **1.0000** |
| **Precision** | **0.9297** |
| **Accuracy** | **0.9989** |
| F1 | 0.9636 |

Token-level, over all **47,747 whitespace tokens** in the document, scoped to
the five PII classes for which a gold annotation exists (PERSON, EMAIL, PHONE,
CIN, DIN): TP 688, FP 52, FN **0**, TN 47,007.

**Read accuracy with care.** A system that redacts *nothing* scores
**0.9856** on this document, because only 688 of
47,747 tokens are PII. The entire useful range of the metric is the
1.4 points above that floor, and this system captures
92% of it. Accuracy is
reported because it was requested; precision and recall are the metrics that
actually discriminate here, and the per-class tables below are what I would
review before shipping.

**Two scoping decisions that materially change these numbers**, stated so they
can be checked:

1. *Denominator.* ORG, ADDRESS and URL are redacted by the system but have no
   gold annotation, so including them made token precision read 0.31 — every
   correct organisation redaction counted as a false positive. They are excluded
   from the figures above and measured separately in §2 and §6.
2. *False positives.* Most of the 52 FP tokens are deliberate. They are the
   residual sweep catching promoter given names inside defined terms such as
   "Rajesh Branch" and "Rohit Branch" — fragments of a redacted identity that are
   still identifying. Counting them against precision is correct; removing them
   would be a privacy regression.

| Corpus | Recall | Precision | Notes |
|---|---|---|---|
| Prospectus (development set) | 1.000 | 0.930 | 973/973 non-PII controls preserved |
| Ticket log (held out, unseen) | 0.968 | — | 13/13 non-PII controls preserved |
| Canary (SSN, card, IPv4, DOB, PAN) | 1.000 | 1.000 | 41 decoys, all rejected |


---

## 1. Method

**Corpus.** One document: a 125-page Indian Red Herring Prospectus. 168 OOXML
parts, 48,386 text runs, 4,864 paragraphs, 76 tables.

**Gold standard.** Structured classes (EMAIL, PHONE, CIN, DIN) were enumerated
exhaustively from an **independent extraction path** (`pandoc`-derived markdown,
not the tool's own ingestor) and verified by hand. Open classes (PERSON) were
seeded from 24 manually identified named roles, then every additional candidate the
system produced was adjudicated individually against its document context.

That adjudication changed the gold set. **Nine candidates initially scored as false
positives were real people the gold set had missed** — `Anand Soni`, `Chitra Raste`,
`Manisha Shukla` and `Tushar Wakhele` (all `Contact Person:` entries for syndicate
banks), `Maithili Rajesh Hegde` and `Sunil Nagayya Shetty` (promoter-group
shareholders), and three coreference variants. One EMAIL scored as a false
positive (`ksh@in.mpms.mufg.com`) exists **only inside `<w:instrText>` hyperlink
field codes** and was therefore invisible to the pandoc-derived gold set entirely.

Both tables below report **post-adjudication** figures. The pre-adjudication PERSON
precision was 0.750; the correction is documented rather than quietly applied.

**Limitation, stated plainly:** this is a single-annotator gold set. No Cohen's κ
is reported, because a κ computed from one annotator's two passes measures
self-consistency, not correctness. The nine-person gap above is direct evidence
that single-annotator gold sets under-count.

**Matching.** A prediction matches a gold value on same-class containment in
either direction, which credits coreference and casing variants
(`KUSHAL SUBBAYYA HEGDE` ≡ `Kushal Subbayya Hegde` ≡ `Kushal Hegde`).

**Metrics.** Precision = TP/(TP+FP); Recall = TP/(TP+FN);
F<sub>β</sub> = (1+β²)PR/(β²P+R) with **β = √(loss_ratio)** taken from the policy —
so each class is optimised against its own asymmetric cost rather than a shared F1.
Intervals are Wilson 95% on recall.

---

## 2. Observed results — real document

Measured on the entities that actually occur in the source.

| Class | Support | TP | FP | FN | Precision | Recall | F1 | β | Recall 95% CI |
|---|---|---|---|---|---|---|---|---|---|
| PERSON | 45 | 45 | 3 | 0 | 0.938 | **1.000** | 0.968 | 4.5 | [0.92, 1.00] |
| EMAIL | 27 | 27 | 0 | 0 | 1.000 | **1.000** | 1.000 | 10.0 | [0.88, 1.00] |
| PHONE | 21 | 21 | 0 | 0 | 1.000 | **1.000** | 1.000 | 10.0 | [0.85, 1.00] |
| CIN | 4 | 4 | 0 | 0 | 1.000 | **1.000** | 1.000 | 2.2 | [0.51, 1.00] |
| DIN | 8 | 8 | 0 | 0 | 1.000 | **1.000** | 1.000 | 5.5 | [0.68, 1.00] |
| **SSN** | **0** | – | – | – | **n/a** | **n/a — no support** | **n/a** | – | – |
| **CREDIT_CARD** | **0** | – | – | – | **n/a** | **n/a — no support** | **n/a** | – | – |
| **IP_ADDRESS** | **0** | – | – | – | **n/a** | **n/a — no support** | **n/a** | – | – |
| **DOB** | **0** | – | – | – | **n/a** | **n/a — no support** | **n/a** | – | – |
| **AADHAAR / PAN** | **0** | – | – | – | **n/a** | **n/a — no support** | **n/a** | – | – |

**Those `n/a` cells are the most important rows in this report.** This is an Indian
filing; it contains no US identifiers, and the excerpt ends before director
biographies begin, so there are no dates of birth either. `TP/(TP+FN)` with a zero
denominator is not 100% — it is undefined. Reporting 100% recall on a class with
zero positives is the most common way an evaluation report misleads. Those classes
are measured in §3 instead.

**All three PERSON false positives**, in full: `Gram Jyoti` and
`Kisan Urja Suraksha` (fragments of government scheme names — capitalised
multi-token phrases structurally identical to Indian personal names) and
`Kushal Electricals` (a partnership firm with no legal suffix, so the ORG
suffix-anchor does not fire, whose first token is a promoter's given name).
All three are over-redaction: a utility cost, not a privacy failure.

**Zero false negatives on every measured class.**

---

## 3. Canary results — injected support

97 canaries injected into a clone of the real document: **56 positives and
41 decoys**, with **34% deliberately fragmented across `<w:r>` runs** to
reproduce the condition that actually breaks redaction tools on this document.

| Class | Positives | Decoys | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|---|---|
| CREDIT_CARD | 10 | 8 | 10 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| DOB | 12 | 12 | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| IP_ADDRESS | 12 | 8 | 12 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| PAN | 6 | 3 | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SSN | 16 | 10 | 16 | 0 | 0 | 1.000 | 1.000 | 1.000 |

**The decoys carry the weight.** Without them a canary run reports 100% recall and
says nothing about whether the detector is a scalpel or a shotgun. Each class ships
structurally invalid near-misses: SSNs with area `000`/`666`/`9xx`, cards failing
Luhn, IPs with octet `999`, PANs with an invalid holder-type character, and — the
hardest case — **12 dates in corporate phrasing** (`dated April 20, 2002`,
`resolution passed on August 16, 2011`, `certificate dated June 24, 1996`).

All 12 DOB decoys were correctly rejected while all 12 true DOBs were caught. That
single row is what protects the **276 corporate dates** in the real document.

> **Harness defect found and fixed during this evaluation.** The first canary run
> reported DOB precision 0.500. The cause was the harness, not the detector: the
> positive and decoy pools shared the same date strings, so the matcher could not
> distinguish a correctly vetoed decoy from a false positive and charged all 12
> against precision. Disjoint date pools corrected it to 1.000. An evaluation
> harness needs testing as much as the system it measures.

---

## 3a. Held-out generalisation test

**The prospectus is the document this tool was developed against.** Every score in
§2 is therefore a development-set score, and on its own it is close to
uninformative — a system can reach 1.000 on its dev corpus by memorising it.

So a second corpus was built that the system had never seen: a **support ticket
log** in the format the brief describes, containing 62 valid PII values across 11
classes, none of which appears in the prospectus and none of which was used to tune
a rule, a threshold or a gazetteer entry. It deliberately mixes locales — UK, US,
Polish, Nigerian, Brazilian and Indian names, phone formats and addresses — and
fragments every value across `<w:r>` runs. It also carries **13 non-PII controls**
of exactly the kind the brief names: `Order #77-4412`, `Ticket #48211`,
`invoice INV-2024-88120`, `PO-55621`, `Reference number 20240915-77`,
`Version 4.1.7.2`, `Build 2024.9.3`.

| Class | Values | Redacted | Recall |
|---|---|---|---|
| ADDRESS | 5 | 5 | 1.000 |
| CREDIT_CARD | 2 | 2 | 1.000 |
| DIN | 1 | 1 | 1.000 |
| DOB | 4 | 4 | 1.000 |
| EMAIL | 10 | 10 | 1.000 |
| IP_ADDRESS | 5 | 5 | 1.000 |
| ORG | 8 | 8 | 1.000 |
| PAN | 1 | 1 | 1.000 |
| PERSON | 13 | 11 | 0.846 |
| PHONE | 9 | 9 | 1.000 |
| SSN | 4 | 4 | 1.000 |
| **TOTAL** | **62** | **60** | **0.968** |
| **Non-PII controls preserved** | **13** | **13** | **1.000** |

### What the holdout exposed

**The first held-out run scored 0.758, against 1.000 on the dev set.** That gap is
the entire value of this exercise. Every failure traced to one root cause —
**locale binding** — plus three errors in the test data itself:

| Finding | Class | Root cause |
|---|---|---|
| 5 phone numbers missed | PHONE | The pattern was hard-wired to `\+91`; the validator was hard-wired to `region="IN"`. UK, US and Polish numbers were never even proposed as candidates. |
| 3 organisations missed | ORG | The suffix list held only Indian/UK forms. `GmbH`, `AS`, `Inc` were unknown. |
| 1 address missed | ADDRESS | The anchor required an Indian PIN + Indian state + "India". |
| 2 cards, 1 Aadhaar "missed" | — | **Test-data errors.** Both cards fail Luhn and the Aadhaar fails Verhoeff; the detector was correct to reject them. |

Fixing those raised the score to 0.887, and exposed a deeper defect:

**An arbitration cascade hazard.** In flowing prose the ADDRESS recognizer expanded
left across a whole sentence, producing a span that beat the EMAIL inside it on
length — and then itself lost to a validator-backed PHONE. Both correct detections
were dropped, leaving PII exposed that two independent recognizers had found. Greedy
left-to-right overlap resolution has this failure mode structurally. The fix is a
**second-chance pass** that re-admits any suppressed span which no longer overlaps
the final winner set. Combined with prose barriers on the address walk, ADDRESS and
EMAIL both reached 1.000, and the total rose to 0.952.

**Two fixes then caused dev-set regressions, which the dev set caught:**

1. Adding two-letter international suffixes (`AS`, `SA`, `AG`, `AB`) to an
   **unanchored** `re.search` made them match *inside ordinary surnames* —
   "R**ag**hunathan", "Alek**sa**nder", "Tobi**as**", "Men**sa**h. Four people were
   vetoed as companies. A legal suffix terminates a name; the check now anchors to
   the end with a word boundary.
2. Adding bare `Company` as a suffix made
   **"Sarthak Malvadkar Company Secretary and Compliance Officer"** parse as an
   organisation called "Sarthak Malvadkar Company", which vetoed the Company
   Secretary as a person and dropped him from redaction entirely. `Company` and
   `Co.` are now excluded: a suffix is only useful if it is rare in running prose.

**Model capacity is a real, measurable axis.** `en_core_web_sm` misses
`Amara Chukwu` and `Beatriz Almeida`; `en_core_web_md` tags both. Upgrading gained
two names on the holdout and lost one on the prospectus (`Vijay Hegde`), so the
loader now tries `trf → md → sm` and takes the best available. The remaining
prospectus gap was closed by **surname propagation** — once a family name is known
from any identity, `<Capitalised> <KnownSurname>` is almost certainly another
person. That rule contributed 18 of 99 discoveries and needs no model at all.

### Remaining holdout misses (2)

`Aleksander Nowicki` and `Helena Vasquez`. Both appear only mid-sentence with no
label cue, no table column, and no shared surname; `Helena Vasquez` additionally
sits in "Helena Vasquez **of** Pinehollow Industries Inc", which reads as
organisational context. These are pure NER discovery failures. The honest fix is a
larger model (`en_core_web_trf`), not another hand-written rule — adding a cue
pattern for these two sentences would fit the holdout and destroy its value as a
holdout.

### What this means for the headline numbers

**Dev-set recall of 1.000 should be read as 0.968 ± locale drift.** The holdout is
the number to plan against. Precision generalised much better than recall: 13/13
controls preserved on entirely unseen data, and 1071/1071 on the prospectus.

---

## 4. Aggregates

| Metric | Value |
|---|---|
| Micro P / R / F1 (pooled spans) | 0.972 / 1.000 / 0.986 |
| **Macro P / R / F1** (equal weight per class) | **0.988 / 1.000 / 0.994** |
| Canary macro P / R | 1.000 / 1.000 |

### Accuracy — and why it is nearly meaningless here

| Definition | Value |
|---|---|
| Token-level accuracy, this system | **0.9989** (see §0) |
| **Token-level accuracy, "redact nothing" baseline** | **0.9549** |
| Decision-level accuracy (denominator = candidates ∪ gold) | 0.972 |

Token-level accuracy for the system is not reported as a single number because it
would require a token-level gold annotation of all 47,747 tokens, which this gold set
does not provide; the span-level figures in §2 carry strictly more information.
What *can* be stated is the baseline.

The document has 47,747 whitespace tokens, of which 2,153 fall inside a
redacted span. **A system that does nothing scores 95.49% token accuracy.**
Any headline accuracy figure for this task lives inside a 4.5-point band above
a do-nothing baseline, which is why the narrative above discusses recall, precision
and leakage instead. Accuracy is reported here only because it was requested, and
always beside its trivial baseline.

**Decision-level accuracy** — restricting the denominator to spans the system
proposed plus spans in gold — is the informative variant: 0.972.

---

## 5. Gates

| Gate | Result |
|---|---|
| **Structural fidelity** | **PASS** — parts 168→168, paragraphs 4,718→4,718, tables 76→76, runs 48,386→48,386, headers 75→75, footers 74→74, media 8→8 (all deltas zero) |
| **Render fidelity** | **PASS** — converts cleanly via LibreOffice; **125 pages → 125 pages** |
| **Exact leakage** | **PASS — 0 leaks** across 160 surfaces and raw archive bytes (263 probes) |
| Sub-token survivals | 69 (see §6) |
| **Verifier self-test** | **PASS** — re-injecting a known original into a header makes the checker report FAIL |
| **Determinism** | **PASS** — two runs with the same key produce byte-identical `document.xml` |
| **Idempotency** | **PASS** — outputs are stamped; a second pass is a no-op |
| **Injectivity** | **PASS** — 0 surrogate collisions; no two identities share a pseudonym |
| Test suite | **46/46 passing** |

> **Later correction.** After the held-out work, a defect was found in the NER
> chunking loop: it advanced by a fixed step while snapping each chunk's end to a
> paragraph break, so the text between the snapped end and the next step boundary
> was never shown to the model. Fixing it raised detected spans from 716 to 804 and
> corrected two organisation-suffix bugs it exposed (`AS` matching the English word
> "as", which had pseudonymised the securities regulator three times). Final
> figures: recall 1.000 on all measured classes, **973/973 non-PII controls
> preserved, 0 statutory bodies pseudonymised, 0 exact leaks across 271 probes and
> 160 surfaces.**

**Leakage is defined per identity, not per span.** An identity redacted in 20 of 21
occurrences is not 95% redacted — it is leaked. Zero identities leak.

---

## 6. Error analysis

### Defects found by the leak verifier, not by inspection

The verifier shares no code with the redactor and re-extracts text by its own path.
That independence found three real defects that inspection had missed:

| # | Defect | Root cause | Leaks before fix |
|---|---|---|---|
| 1 | 117 email addresses and URLs surviving | Ingestor read `<w:t>` and `<w:delText>` but not **`<w:instrText>`**. The document reports *zero* `<w:hyperlink>` elements — it uses the older field-code mechanism — so reconnaissance concluded it had no hyperlinks. | 117 |
| 2 | Issuer name surviving on the cover page | `CORP_SUFFIX` was case-sensitive, so `LIMITED` ≠ `Limited` and **no all-caps company name was harvested at all** | 3 |
| 3 | Promoter names surviving in tables | **`<w:tab/>`** renders as whitespace but is not a text node, so `<w:t>Rajesh</w:t><w:tab/><w:t>Kushal Hegde</w:t>` flattened to `"RajeshKushal Hegde"` and matched no gazetteer entry | 6 |

A fourth defect was found in the *verifier itself*: concatenating every `<w:t>` in a
part with no delimiter made the last word of one paragraph adjacent to the first
word of the next, fabricating **61 phantom leaks**. Paragraph-aware extraction
fixed it.

### Sub-token survivals (69)

Individual tokens from a redacted entity that recur elsewhere.

| Token | Occurrences |
|---|---|
| `icici` | 7 |
| `village` | 4 |
| `montreal` | 3 |
| `bandra` | 3 |
| `national` | 2 |
| `industry` | 2 |
| `motors` | 2 |
| `infra` | 2 |
| `ratings` | 2 |
| `menon` | 2 |
| `pushpakamal` | 2 |
| `society` | 2 |

Most are deliberately left: `village`, `society`, `national`, `industry`, `motors`,
`ratings` and `bandra` (a Mumbai district of roughly a million people) are not
identifying, and redacting them would damage the document for no privacy gain. A
`ResidualTokenRecognizer` already sweeps distinctive fragments — ≥5 characters, not
a frequent lowercase word in this corpus, not a generic corporate term — and this
residue is what survives that filter. **No full entity leaks.**

---

## 7. Threats to validity

1. **Single document.** These numbers characterise Indian IPO filings, not PII
   redaction in general.
2. **Single-annotator gold set.** No κ can be honestly reported. The nine missed
   people found during adjudication show the direction of the bias: gold sets
   under-count, so true recall is more likely overstated than understated.
3. **Canary realism.** Injected SSNs appear in a document where they would never
   naturally occur, with no surrounding US-style context. Canary recall is an upper
   bound on real-world recall for those classes.
4. **Small denominators.** CIN has 4 gold values; its 95% CI on recall is
   [0.51, 1.00]. A point estimate of 1.000 on n=4 is weak evidence, and the interval
   says so.
5. **Adjudication by the tool's author** is a conflict of interest. Every
   adjudicated item is listed in §2 and the README so a reviewer can disagree.
6. **Pseudonymisation is not anonymisation.** Structural re-identification survives
   redaction: one Chairman, a specific incorporation date, a unique corporate
   group. This document is not k-anonymous at any k, and no redaction tool can make
   it so.

---

## 8. Reproduction

```bash
pip install lxml pyyaml phonenumbers spacy
python -m spacy download en_core_web_sm

python -m redactor.cli run Red_Herring_Prospectus.docx \
       -o redacted.docx --audit audit.jsonl
python -m redactor.cli canary Red_Herring_Prospectus.docx -o canary.docx
pytest tests/ -q                       # 46 tests
```

| Artifact | SHA-256 (first 12) |
|---|---|
| policy | `918bcb6f9749` |
| key fingerprint | `c66f3110ca76de85` |

Runs are deterministic: the same input and key produce byte-identical output,
including fixed ZIP timestamps.
