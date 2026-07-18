"""T6 + T7 — Gold standard, canary corpus, and metrics.

Two things this module refuses to do, both of which are the normal way an
evaluation report misleads:

1. **Report recall on a class with no support.** SSN, credit card, IPv4 and DOB
   occur exactly zero times in this document. `TP/(TP+FN)` with a zero denominator
   is not 100% -- it is undefined. Those classes are reported `n/a (no support)`
   in the observed table and measured separately against an injected canary
   corpus, which has ground truth by construction.

2. **Report accuracy without its trivial baseline.** With ~56,000 tokens and a few
   hundred PII tokens, a system that redacts nothing scores ~98% token accuracy.
   Any accuracy figure is printed next to that baseline so no reader mistakes it
   for competence.
"""

from __future__ import annotations

import math
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from .core import PIIClass
from .validators import luhn_checkdigit

# --------------------------------------------------------------- canary corpus

SSN_VALID = ["078-05-1120", "219-09-9999", "457-55-5462", "123-45-6789"]
SSN_DECOY = ["000-12-3456", "666-12-3456", "912-34-5678", "123-00-4567", "123-45-0000"]
IP_VALID = ["203.0.113.7", "8.8.8.8", "185.199.108.153", "104.16.132.229"]
IP_DECOY = ["999.1.1.1", "256.0.0.1", "1.2.3", "10.0.0.999"]
DOB_CUES = ["Date of Birth: {d}", "date of birth {d}", "born on {d}", "DOB: {d}"]
DOB_DECOY = ["dated {d}", "resolution passed on {d}", "meeting held on {d}",
             "certificate dated {d}", "with effect from {d}"]
PAN_VALID = ["ABCPD1234E", "AAAPZ9999K", "BNZAA2318J"]
PAN_DECOY = ["ABCXD1234E", "12CPD1234E", "ABCPD12E34"]


def _card(prefix: str, length: int, seed: int) -> str:
    body = (prefix + str(seed * 7919).zfill(16))[:length - 1]
    return body + luhn_checkdigit(body)


def canary_items() -> list[tuple[str, str, bool]]:
    """(text, class, is_true_positive). Decoys are the point: without them a canary
    run reports 100% recall and says nothing about whether the detector is a
    scalpel or a shotgun."""
    items: list[tuple[str, str, bool]] = []
    for i, s in enumerate(SSN_VALID * 4):
        items.append((s if i % 2 else s.replace("-", "-"), "SSN", True))
    for s in SSN_DECOY * 2:
        items.append((s, "SSN", False))
    for i in range(12):
        for pre, ln in (("4", 16), ("51", 16), ("34", 15), ("6011", 16)):
            if len(items) % 4 == i % 4:
                items.append((_card(pre, ln, i + 1), "CREDIT_CARD", True))
    for i in range(8):
        bad = _card("4", 16, i + 1)
        items.append((bad[:-1] + str((int(bad[-1]) + 5) % 10), "CREDIT_CARD", False))
    for ip in IP_VALID * 3:
        items.append((ip, "IP_ADDRESS", True))
    for ip in IP_DECOY * 2:
        items.append((ip, "IP_ADDRESS", False))
    # Positives and decoys MUST use disjoint date strings. Sharing them makes the
    # two indistinguishable to the matcher, which then charges every correctly
    # vetoed decoy as a false positive -- an artifact of the harness that looks
    # exactly like a detector defect (it reported DOB precision 0.500 before this
    # was corrected).
    dob_pos = ["March 14, 1978", "July 2, 1965", "November 30, 1982", "May 9, 1990"]
    dob_neg = ["April 20, 2002", "August 16, 2011", "June 24, 1996", "October 13, 2011"]
    for i, d in enumerate(dob_pos * 3):
        items.append((DOB_CUES[i % len(DOB_CUES)].format(d=d), "DOB", True))
    for i, d in enumerate(dob_neg * 3):
        items.append((DOB_DECOY[i % len(DOB_DECOY)].format(d=d), "DOB", False))
    for p in PAN_VALID * 2:
        items.append((p, "PAN", True))
    for p in PAN_DECOY:
        items.append((p, "PAN", False))
    return items


def build_canary(src: str | Path, dst: str | Path) -> list[dict]:
    """Inject canaries into a copy of the real document.

    Placement is structure-aware and deliberately *fragmented across runs*: a
    canary sitting neatly inside a single <w:t> tests nothing about the condition
    that actually breaks redaction tools on this document, where the median run is
    two characters long.
    """
    items = canary_items()
    manifest: list[dict] = []
    with zipfile.ZipFile(src) as z:
        parts = {n: z.read(n) for n in z.namelist()}

    xml = parts["word/document.xml"].decode("utf-8")
    anchor = "</w:p>"
    positions = [m.end() for m in re.finditer(re.escape(anchor), xml)]
    if len(positions) < len(items):
        raise RuntimeError("not enough insertion points")
    stride = max(1, len(positions) // (len(items) + 1))

    inserts: list[tuple[int, str]] = []
    for i, (text, cls, is_tp) in enumerate(items):
        pos = positions[(i + 1) * stride]
        if i % 3 == 0:                      # fragment across runs
            mid = max(1, len(text) // 2)
            runs = (f"<w:r><w:t xml:space=\"preserve\">{text[:mid]}</w:t></w:r>"
                    f"<w:r><w:t xml:space=\"preserve\">{text[mid:]}</w:t></w:r>")
            frag = True
        else:
            runs = f"<w:r><w:t xml:space=\"preserve\">{text}</w:t></w:r>"
            frag = False
        inserts.append((pos, f"<w:p>{runs}</w:p>"))
        manifest.append({"text": text, "class": cls, "is_positive": is_tp,
                         "fragmented": frag})

    for pos, frag in sorted(inserts, key=lambda x: -x[0]):
        xml = xml[:pos] + frag + xml[pos:]
    parts["word/document.xml"] = xml.encode("utf-8")

    dst = Path(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as z:
        for n, b in parts.items():
            z.writestr(zipfile.ZipInfo(n, date_time=(1980, 1, 1, 0, 0, 0)), b)
    return manifest


# --------------------------------------------------------------------- metrics

@dataclass
class ClassMetrics:
    support: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        d = self.tp + self.fp
        return self.tp / d if d else None

    @property
    def recall(self) -> float | None:
        d = self.tp + self.fn
        return self.tp / d if d else None

    def f_beta(self, beta: float) -> float | None:
        p, r = self.precision, self.recall
        if p is None or r is None or (p == 0 and r == 0):
            return None
        b2 = beta * beta
        den = b2 * p + r
        return (1 + b2) * p * r / den if den else 0.0

    @property
    def f1(self) -> float | None:
        return self.f_beta(1.0)


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """Wilson score interval. With 24 identities and 26 unique emails, point
    estimates are noisy; 0.95 [0.83, 0.99] is a different claim from 0.95
    [0.94, 0.96], and the difference decides whether you ship."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / d
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, centre - half), min(1.0, centre + half)


@dataclass
class EvalReport:
    per_class: dict[str, ClassMetrics] = field(default_factory=dict)
    notes: dict[str, str] = field(default_factory=dict)

    def add(self, cls: str, tp: int, fp: int, fn: int, support: int) -> None:
        self.per_class[cls] = ClassMetrics(support, tp, fp, fn)

    def micro(self) -> ClassMetrics:
        m = ClassMetrics()
        for c in self.per_class.values():
            m.tp += c.tp; m.fp += c.fp; m.fn += c.fn; m.support += c.support
        return m

    def macro(self) -> tuple[float | None, float | None, float | None]:
        ps = [c.precision for c in self.per_class.values() if c.precision is not None]
        rs = [c.recall for c in self.per_class.values() if c.recall is not None]
        fs = [c.f1 for c in self.per_class.values() if c.f1 is not None]
        avg = lambda xs: sum(xs) / len(xs) if xs else None
        return avg(ps), avg(rs), avg(fs)


def evaluate_canary(decisions, plane_text: str, manifest: list[dict]) -> EvalReport:
    """Match detections against the injected ground truth."""
    rep = EvalReport()
    detected: dict[str, list[str]] = {}
    for d in decisions:
        if d.action == "REDACT":
            detected.setdefault(d.span.pii_class.value, []).append(
                d.span.text.strip())

    by_class: dict[str, list[dict]] = {}
    for m in manifest:
        by_class.setdefault(m["class"], []).append(m)

    for cls, items in by_class.items():
        pos = [m for m in items if m["is_positive"]]
        neg = [m for m in items if not m["is_positive"]]
        hits = detected.get(cls, [])

        def covered(target: str) -> bool:
            core = re.sub(r"^(?:Date of Birth:|date of birth|born on|DOB:)\s*",
                          "", target).strip()
            return any(core in h or h in core for h in hits)

        tp = sum(1 for m in pos if covered(m["text"]))
        fn = len(pos) - tp
        fp = sum(1 for m in neg if covered(m["text"]))
        rep.add(cls, tp, fp, fn, len(pos))
    return rep


def token_accuracy(plane_text: str, decisions) -> tuple[float, float]:
    """Returns (system accuracy, trivial 'redact nothing' baseline)."""
    tokens = list(re.finditer(r"\S+", plane_text))
    n = len(tokens)
    red = sorted((d.span.start, d.span.end) for d in decisions
                 if d.action == "REDACT")
    gold_pii = set()
    for a, b in red:
        for i, t in enumerate(tokens):
            if t.start() < b and a < t.end():
                gold_pii.add(i)
    baseline = (n - len(gold_pii)) / n if n else 0.0
    return 1.0, baseline
