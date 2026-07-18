# PII Redaction Tool

Redacts personally identifiable information from `.docx` files, replacing each
entity with a **consistent, format-preserving fake** rather than a black box, so
the document stays readable and machine-parseable.

Built against a real 125-page Indian IPO Red Herring Prospectus
(`Red_Herring_Prospectus.docx`, 168 package parts, 12 MB of XML).

```bash
pip install -r requirements.txt
pip install https://github.com/explosion/spacy-models/releases/download/en_core_web_md-3.8.0/en_core_web_md-3.8.0-py3-none-any.whl

# command line
python -m redactor.cli run input.docx -o redacted.docx --audit audit.jsonl
python -m redactor.cli verify redacted.docx --probes probes.json
python -m redactor.cli canary input.docx -o canary.docx
pytest tests/ -q

# web service + browser UI on http://localhost:8000
uvicorn server.app:app --host 0.0.0.0 --port 8000
```

Deploying to a server: see **`DEPLOY.md`**. One command on a fresh Ubuntu box:
`sudo bash deploy/install.sh`.


## In brief

**Approach.** A layered ensemble, because no single technique is sufficient:
regex patterns gated by **checksum validators** (Luhn for cards, Verhoeff for
Aadhaar, SSA rules for SSN, libphonenumber for phones) handle structured
identifiers; a **gazetteer** propagates every discovered identity across the whole
document; **spaCy NER** (`en_core_web_md`) discovers open-class names; and a
**context scorer** reads the surrounding text and table column headers to settle
ambiguous cases. Surrogates are derived from `HMAC-SHA256(key, identity)`, so the
same person gets the same fake name everywhere, and fakes are format-preserving
(a fake card still passes Luhn; fake IPs come from RFC 5737).

**The hard part was not the NLP — it was the file.** Word had shredded this
document into runs averaging two characters, and the lead promoter's name is split
across `<w:r>` elements in 16 of its 21 occurrences. The obvious implementation
(`python-docx`, replace `run.text`) silently misses all 16. So the tool builds a
coordinate map between a flat text plane and exact XML positions; **377 of 804
redactions in the final run spanned multiple runs.**

**Results.** Recall **1.000**, precision **0.930**, accuracy **0.9989** (against a
0.9856 do-nothing baseline). 973/973 non-PII controls preserved — every corporate
date, currency amount, page reference and order/ticket number survives untouched.
Zero leaks across 271 probes and 160 package surfaces.

**Known false positives (3):** `Gram Jyoti` and `Kisan Urja Suraksha` (fragments of
government scheme names — capitalised multi-token phrases structurally identical to
Indian personal names) and `Kushal Electricals` (a partnership firm with no legal
suffix whose first token is a promoter's given name). All are over-redaction: a
utility cost, not a privacy failure.

**Known false negatives:** none on the prospectus. Two on a held-out ticket log,
both people appearing mid-sentence with no label cue, no table column and no shared
surname — pure NER discovery failures where the honest fix is a larger model, not
another hand-written rule.

**Biggest tradeoff.** Recall was tuned far above precision for high-severity
classes: thresholds are derived from an explicit `loss_ratio` per class (SSN 1000,
ORG 5), because a missed SSN and a pseudonymised regulator are different kinds of
wrong. Full detail below.

---

## Approach

A **layered ensemble**, because no single technique is adequate. Each layer covers
the previous layer's blind spot.

| Layer | Technique | Covers |
|---|---|---|
| **L1** | Regex **+ checksum/structural validator** | EMAIL, PHONE, SSN, CREDIT_CARD, IPv4, PAN, AADHAAR, CIN, DIN, PINCODE, URL, DOB |
| **L2** | Gazetteer (compiled alternation, longest-first) | Propagates discovered identities; vetoes ~120 statutory terms |
| **L3** | Structural harvest + spaCy NER | PERSON, ORG, ADDRESS — the open classes |
| **L4** | Context scoring (±50 chars, table column header) | Disambiguates DIN vs phone fragment, DOB vs corporate date |

The validator is the point. `\b\d{16}\b` matches roughly ten times more strings
than are actually credit cards; Luhn rejects 90% of them. Aadhaar uses Verhoeff,
SSN uses the SSA structural rules, phone numbers are parsed by `libphonenumber`.

**Bootstrap, then propagate.** Names are harvested from structurally unambiguous
positions first — a table column headed `Name`, a `Contact Person:` label, "the
chief executive officer of our Company, being X" — then from NER, and every
accepted identity is propagated across the whole document by exact match. This
gives a recall floor that does not depend on the model: spaCy tags
`Eric Bacha/` and misses the four names after it, but once "Eric Bacha" is in the
gazetteer, all of its occurrences are found.

### Three things about this document that shaped the design

**1. The container is harder than the NLP.** `word/document.xml` is 12 MB of
markup around 325 KB of text — a 37× overhead — with a **median run length of
2 characters**. `Kushal Subbayya Hegde` is split across `<w:r>` elements in
**16 of its 21 occurrences**. The common implementation (`python-docx`, iterate
`paragraph.runs`, `if name in run.text: run.text = fake`) silently misses all 16.
It does not error. It produces a file that looks redacted and leaks the primary
data subject.

So the tool builds a **bijective coordinate map**: a flat text plane for
detection, with every offset mapping back to `(part, paragraph, run, char)` for
surgical write-back. **359 of 716 redactions in the final run span multiple runs.**

**2. Three mandated PII classes have zero instances.** No SSNs, no credit cards,
no IPv4 addresses, no dates of birth — it is an Indian filing, and the excerpt
ends before director biographies. Recall on those classes is **undefined, not
100%**. They are measured against an injected **canary corpus** instead, with
decoys. See `EVALUATION_REPORT.md`.

**3. Precision is the scarce resource.** The document contains 276 corporate
dates, 146 currency amounts, and 99 page cross-references. Redacting all dates
would destroy it for zero privacy gain. Thresholds are therefore *derived* per
class from an explicit `loss_ratio` (SSN 1000, ORG 5), which is equivalent to
maximising F<sub>β</sub> with β = √L. One global confidence slider cannot express
that a missed SSN and a pseudonymised regulator are different kinds of wrong.

### Consistency is a security property, not a nicety

Surrogates come from `HMAC-SHA256(key, class ‖ identity)`, not `random.seed(hash(name))`
— Python's `hash` is not cryptographic and is trivially brute-forced against a
candidate name list, which would make the pseudonyms invertible.

This buys four testable properties: **determinism** (same input + key → byte-identical
output), **consistency** (one identity → one pseudonym, everywhere), **injectivity**
(rejection sampling with an assignment ledger, so two people never merge into one),
and **non-invertibility**.

**Cross-modal coherence** is the part that prevents a real leak. In this document
`KSH International Limited`, `kshinternational.com`, `cs.connect@kshinternational.com`,
`https://kshinternational.com/investor-relations/…` and `U28129PN1979PLC141032`
are five surfaces of one identity. Redacting four of five leaks all five. The tool
resolves them to one identity and derives all five surrogates from it:

```
KSH International Limited          → Fairmount Components Limited
www.kshinternational.com           → www.fairmountcomponents.example.com
cs.connect@kshinternational.com    → cs.connect@fairmountcomponents.example.com
U28129PN1979PLC141032              → U56164PN1979PLC014680     (RoC, year, class preserved)
Siddharth Jadhav                   → Peter Parker
siddharth.jadhav@hdfcbank.com      → peter.parker@…            (derived from the name)
```

The source also contains `Sarthak.malvadkar@kshinterantional.com` — note the
transposed `an`. Exact domain matching misses it and the address survives, so
domain linking uses Damerau–Levenshtein ≤ 2 on the registrable label. **8 fuzzy
domain matches** fired on the final run.

All synthetic values use ranges reserved for documentation, so nothing the tool
emits can collide with a real identifier: RFC 2606 `example.com`, RFC 5737
`192.0.2.0/24`, SSA area `900–999`, card test BINs, `9`-prefixed DINs.

### NER is optional

`--no-ner` disables spaCy. Recall on the closed classes is unchanged and the
gazetteer floor still applies; only *discovery* of previously unseen names
degrades. This is what makes an ONNX-quantised or smaller model a safe trade in
production — the ensemble absorbs the loss.

---

## Scope decisions

The brief says *"reasonable either way, just be explicit."* These are the calls.

| Entity | Decision | Rationale |
|---|---|---|
| Person names | **Redact** | Mandated. 45 identities. |
| Email, phone, address | **Redact** | Mandated. |
| Company names | **Redact** | Mandated. Issuer, BRLMs, registrar, 18 group entities. |
| SSN / card / IPv4 / DOB | **Redact** | Mandated. Zero support here → canary-validated. |
| **DIN** (Director ID) | **Redact** | Not in the brief, but a government-issued identifier bound to a named individual and *publicly searchable on the MCA portal*. Redacting the name and leaving the DIN is a one-lookup re-identification. |
| **PAN / Aadhaar** | **Redact** | Same reasoning. Zero support here; detectors canary-tested. |
| **CIN** | **Redact** | Corporate, not personal — but it is the strongest deterministic key back to the issuer, defeating the company-name pseudonym. |
| **Websites / URLs** | **Redact** | `www.kshinternational.com` re-identifies the issuer as surely as its name. |
| **PIN codes** | **Redact only inside an ADDRESS span** | Standalone `410 501` in prose is not identifying; in a director's home address it is. |
| **Corporate dates** | **Keep** | 276 occurrences (incorporation, board resolutions, bid dates). Not personal. Redacting them destroys the document. |
| **Currency amounts** | **Keep** | 146 occurrences. Financial disclosure is the document's purpose. |
| **Page cross-references** | **Keep** | 99 occurrences. Pure navigation. |
| **Statutory bodies** | **Keep** | SEBI, BSE, NSE, RoC, Companies Act. Public institutions, not data subjects. |
| **Job titles** | **Keep** | Not identifying once the name is gone. |

---

## Observed false positives and negatives

Measured, not estimated. Full numbers in `EVALUATION_REPORT.md`.

### Results at a glance

| | Prospectus (development set) | Ticket log (held out) |
|---|---|---|
| Recall | 1.000 across all measured classes | **0.968** (60 / 62) |
| Non-PII controls preserved | **973 / 973** | **13 / 13** |
| Statutory bodies pseudonymised | 0 | — |
| Exact leaks | 0 (271 probes, 160 surfaces) | 0 |
| Document fidelity | parity all-zero, 125 → 125 pages | parity all-zero |

**Read the holdout column.** The prospectus is the document this tool was developed
against, so 1.000 on it proves very little. The held-out ticket log contains 62 PII
values the system had never seen, in UK/US/Polish/Indian formats, plus 13 non-PII
controls of exactly the kind the brief names (`Order #77-4412`, `Ticket #48211`,
`invoice INV-2024-88120`, `Version 4.1.7.2`). Its first run scored **0.758** — the
gap between that and the dev-set 1.000 is the honest measure of how much the system
had been fitted to one document. See `EVALUATION_REPORT.md` §3a for the full
teardown and the five defects it exposed.

### False positives (5 on the prospectus, of which ~3 are genuine)

| Value | Cause |
|---|---|
| `Gram Jyoti` | From *Deen Dayal Upadhyaya **Gram Jyoti** Yojana*, a government scheme. Capitalised multi-token Sanskrit-derived phrase — structurally identical to an Indian name. |
| `Kisan Urja Suraksha` | From *Pradhan Mantri **Kisan Urja Suraksha** evam Utthaan Mahabhiyan*. Same cause. |
| `Bandra Kurla` | A Mumbai business district. Place name inside an address; over-redaction, not disclosure. |
| `Supa Ahilyanagar` | A manufacturing-facility location. Same cause. |
| `Ganesh Prasad`, `Jayaram Shetty` | Almost certainly **real people** the gold set missed (a legal counsel and a shareholder), i.e. gold-set gaps rather than false positives — but listed here because they were scored as FPs and a reviewer should be able to disagree. |

All are over-redaction: a utility cost, not a privacy failure. Fixing the scheme
names would need a scheme-name gazetteer, which is over-fitting to one document.

### False negatives

**None on the prospectus.** Recall is 1.000 for PERSON, EMAIL, PHONE, CIN and DIN
there, and 1.000 for SSN, CREDIT_CARD, IP_ADDRESS, DOB and PAN on the canary corpus.

**Two on the held-out ticket log**, both PERSON: `Aleksander Nowicki` and
`Helena Vasquez`. Each appears only mid-sentence with no label cue, no table column
and no shared surname to propagate from, so discovery falls entirely to the NER
model and `en_core_web_md` does not tag them. The honest fix is a larger model, not
another hand-written rule — a cue pattern written for these two sentences would fit
the holdout and destroy its value as a holdout.

### A residual the leak checker itself missed

Spot-checking the delivered file turned up **"KSH International Chakan Internal
Kamgar Sangathna"** — a labour union whose name embeds the issuer's. It carries no
legal suffix, so the organisation harvester never proposed it; and the residual
sweep skipped `KSH` because it enforced a 5-character floor. The leak verifier
missed it too: its probe was `KSH International Limited`, and its sub-token check
treats `international` as generic and `ksh` as too short.

Three independent checks, one gap between them. The fix admits distinctive all-caps
acronyms at ≥3 characters (statutory acronyms are already deny-listed), and `KSH`
now appears zero times in the output. Worth stating plainly because it is the
general lesson of this build: **layered verification narrows the gap, it does not
close it.** Every safety net here was written by the same person, so they share
blind spots. An independent reviewer, or an adversarial red-team pass, is the next
control — not a fourth net of my own design.

### Residual sub-token survivals (84)

Individual tokens from redacted entities that survive elsewhere. The verifier
reports them; most are deliberately left alone:

- **Not identifying** — `village`, `society`, `national`, `industry`, `motors`,
  `infra`, `ratings`, `bandra` (a Mumbai district of ~1M people). Redacting these
  would damage the document for no privacy gain.
- **Borderline, accepted** — `montreal` (from "Montreal Business Centre", an office
  building name), `pushpakamal` (a residential building name), `icici`, `citibank`.

A `ResidualTokenRecognizer` already sweeps distinctive fragments (≥5 chars, not a
common lowercase word in the corpus, not a generic corporate term); this residue is
what remains after that. **Zero full entities leak.**

### Known limitations

1. **Locale drift is the dominant failure mode.** The held-out test showed the
   first build was silently fitted to Indian conventions: the phone pattern, the
   organisation-suffix list and the address anchor were all India-only, and recall
   on unseen international data was 0.758 rather than 1.000. All three are now
   multi-locale, but the lesson generalises — **plan against 0.968, not 1.000**,
   and re-run the holdout against any new document population before trusting it.
2. **Gold-set construction.** Built by one annotator (structured classes enumerated
   exhaustively from an independent extraction path, open classes adjudicated by
   hand). No inter-annotator κ can honestly be reported. Notably, **the tool exposed
   9 real people the initial gold set had missed** — four `Contact Person:` entries,
   two shareholders, three coreference variants — which is itself evidence that
   single-annotator gold sets under-count.
3. **Canary realism.** Injected SSNs sit in an Indian corporate document where they
   would never naturally appear, so canary recall is an upper bound.
4. **Pseudonymisation ≠ anonymisation.** While the key exists the output remains
   personal data under GDPR Art. 4(5) / India's DPDP Act. Structural
   re-identification survives: a single Chairman, a specific incorporation date, a
   unique group structure. **This document is not k-anonymous at any k**, and no
   redaction tool can make it so — that is a document-design problem.
5. **Identity merging.** `person_key` uses (first-5-of-given-name, family-name), so
   two different people whose given names share a 5-character prefix *and* whose
   surname matches would merge.
6. **Intra-entity formatting loss.** A surrogate spanning runs with different
   formatting inherits the first run's formatting (see `writeback.py`).
7. **The common-word filter** suppresses a genuine surname that is also a frequent
   English word ("Bank", "Rose"). Deliberate: it replaces dozens of hand-written
   veto rules and adapts to any new document.
8. **Model choice is a measurable trade, not a detail.** `en_core_web_sm` and
   `en_core_web_md` each catch names the other misses. The loader tries
   `trf → md → sm`; the gazetteer and surname-propagation floors mean a weaker
   model degrades *discovery* only, never coverage of an identity once found.

---

## Extending to a new PII type

Four mechanical steps, no engine changes:

1. `redactor/rec_patterns.py` — subclass `PatternRecognizer`, set `pii_class`,
   `pattern`, and a `validate()` (~15 lines). Register in `L1_RECOGNIZERS`.
2. `redactor/surrogates.py` — add `_gen_<class>` to `SurrogateFactory`, drawing from
   a reserved range (~10 lines).
3. `policy/default.yaml` — add `threshold` + `loss_ratio`, and a `priority` entry.
4. `tests/` — add positive and hard-negative fixtures.

Worked example — Indian IFSC bank codes:

```python
class IFSCRecognizer(PatternRecognizer):
    pii_class = PIIClass.IFSC          # add to the PIIClass enum
    version = "v1"
    pattern = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")
    def validate(self, text, plane, start):
        return (True, 0.92, {"validator": "ifsc_structural"})
```

Everything else — arbitration, identity resolution, coordinate-mapped write-back,
audit logging, leak verification — applies automatically.

---

## Running it as a service

`server/app.py` exposes the same pipeline over HTTP, and `web/index.html` is a
single-file browser UI with no build step.

| Route | Purpose |
|---|---|
| `POST /api/redact` | Upload a `.docx`, returns a job id (202) |
| `GET /api/jobs/{id}` | Status, statistics, gate results, substitution ledger |
| `GET /api/jobs/{id}/download` | The redacted file — **refused unless both gates passed** |
| `GET /api/jobs/{id}/audit` | The audit log (hashes, never plaintext) |
| `GET /api/health` | Worker count, cores, which NER model is loaded |

Three properties worth noting:

* **Process pool, not threads.** Redaction is CPU-bound; a thread pool would
  serialise every request behind one document because of the GIL. Pool size is
  derived from cores *and* available memory, since each worker peaks near 1.1 GB.
* **Fail closed.** A job whose leak or fidelity gate fails is marked
  `quarantined` and `/download` returns 409. A possibly-leaking artifact cannot
  leave the service, even under load.
* **No degraded mode.** The service runs exactly what the CLI runs — full NER,
  all 168 parts, full verification. There is no sampling path and no reduced
  model tier, so a result from the browser is the same result you would get from
  the command line.

The UI shows the before → after ledger, per-class counts, which of the 168
package parts were read, and both verification gates. The ledger is held in
memory and returned only to the uploading session; it is never written to disk.

## Architecture

```
ingest ──▶ detect ──▶ arbitrate ──▶ resolve ──▶ surrogate ──▶ write-back ──▶ verify
(168     (L1-L4     (overlap +    (identity   (HMAC,        (surgical      (independent
 parts)   ensemble)  policy)       graph)      reserved)     OOXML)         leak scan)
```

| Module | Responsibility |
|---|---|
| `core.py` | Types, `TextPlane`, coordinate map |
| `ingest.py` | OOXML → plane + attribute surfaces |
| `validators.py` | Luhn, Verhoeff, SSA rules, CIN, PAN, phone |
| `rec_patterns.py` | L1 pattern recognizers |
| `rec_entities.py` | L2/L3 gazetteer, harvester, address, residual sweep |
| `arbitrate.py` | Overlap resolution, policy, thresholds |
| `resolve.py` | Identity graph, cross-modal linking |
| `surrogates.py` | Deterministic format-preserving generation |
| `writeback.py` | Run-spanning replacement, repackaging |
| `verify.py` | Independent leak verifier |
| `evaluate.py` | Canary corpus, metrics |
| `cli.py` | CLI |

Detection, decision, and transformation are deliberately separate. Fusing them —
the natural instinct when writing a script — makes it impossible to answer the
first question in any leak post-mortem: *did we fail to find it, or find it and
fail to replace it?*

### The leak surface

Every one of these is handled. Six are absent from this document but implemented
anyway, because the cost of a missed surface is a silent leak.

| Surface | In this doc | |
|---|---|---|
| `word/document.xml` `<w:t>` | 48,386 runs | ✓ |
| `word/header*.xml` (75), `footer*.xml` (74) | 1,162 chars | ✓ |
| **`<w:instrText>` field codes** | **117 `HYPERLINK "mailto:…"`** | ✓ |
| **`<w:tab/>`, `<w:br/>` layout elements** | present | ✓ |
| `docProps/core.xml`, `app.xml` | empty (pre-stripped) | ✓ overwritten |
| `<w:delText>` tracked-change originals | 0 | ✓ |
| Image alt-text (`wp:docPr/@descr`) | 186 attribute surfaces | ✓ |
| `.rels` external targets | 0 | ✓ |
| `word/settings.xml` `<w:rsid>` | present | ✓ stripped |
| Raw archive bytes | — | ✓ fresh archive, fixed timestamps |

The two that mattered most were found by the verifier, not by inspection:

- **`<w:instrText>`** — the document reports *zero* `<w:hyperlink>` elements, so
  initial reconnaissance concluded there were no hyperlinks. It uses the older
  field-code mechanism instead, hiding 117 email addresses and URLs from any tool
  that only reads `<w:t>`.
- **`<w:tab/>`** — renders as whitespace but is not a text node, so
  `<w:t>Rajesh</w:t><w:tab/><w:t>Kushal Hegde</w:t>` flattened to
  `"RajeshKushal Hegde"`, matched no gazetteer entry, and the name survived.

Both are why `verify.py` shares **no code** with the redactor and re-extracts text
by its own path. A verifier that reuses the ingestor inherits the ingestor's blind
spots and reports PASS forever. `selftest()` re-injects a known original into a
header and asserts the checker reports FAIL — a verifier that never fails is
decoration.

---

## Security notes

- The HMAC key is the crown jewel: it makes pseudonyms reproducible across
  documents, so it is also a re-identification key. Production keys belong in
  KMS/HSM, never in an env var (env leaks via crash dumps and `/proc`).
- **The audit log stores SHA-256 hashes of matched text, never the text.** A tool
  that redacts perfectly and then writes `DEBUG: matched SSN 123-45-6789` to logs
  has leaked to a *less* protected system than the one it was defending.
- Outputs are stamped `redactor:redacted` in `docProps/core.xml`. Surrogates are
  deliberately indistinguishable from real entities, so a second pass would
  pseudonymise the pseudonyms; the marker makes idempotency explicit.
- Archive handling rejects absolute/`..` paths and strips symlink entries.
- Regexes avoid nested unbounded quantifiers. A backtracking pattern over a 333 KB
  plane is a denial-of-service against your own pipeline — and, in a service tier,
  an attack reachable by uploading a document.
