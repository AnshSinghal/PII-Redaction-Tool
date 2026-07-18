"""T3 — Arbitration and policy.

Four recognizers will claim the same characters. `siddharth.jadhav@hdfcbank.com`
is simultaneously an EMAIL (pattern), a PERSON (NER firing on the local part) and
an ORG (NER firing on "hdfcbank"). Acting on all three yields corrupt output like
`john.doe@[ORG]e.com`. Arbitration is a correctness requirement, not a tidy-up.

Losing spans are never discarded -- they are recorded with `action="SUPPRESS"` and
a reason, so the audit log can answer "what did we consider and reject?".
"""

from __future__ import annotations

import bisect
import hashlib
import re
from pathlib import Path

import yaml

from .core import Decision, PIIClass, RawSpan, TextPlane


class Policy:
    def __init__(self, data: dict, source_text: str = ""):
        self.data = data
        self.version = data.get("version", "0")
        self.classes = data.get("classes", {})
        self.priority = {c: i for i, c in enumerate(data.get("priority", []))}
        self.allow = [(a["name"], re.compile(a["regex"]))
                      for a in data.get("allowlist", [])]
        self.review = data.get("review_queue", {"enabled": True, "delta": 0.15})
        self.surrogates = data.get("surrogates", {})
        self.sha256 = hashlib.sha256(
            (source_text or yaml.safe_dump(data, sort_keys=True)).encode()
        ).hexdigest()

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        raw = Path(path).read_text(encoding="utf-8")
        return cls(yaml.safe_load(raw), raw)

    def threshold(self, c: PIIClass) -> float:
        return float(self.classes.get(c.value, {}).get("threshold", 0.5))

    def loss_ratio(self, c: PIIClass) -> float:
        return float(self.classes.get(c.value, {}).get("loss_ratio", 10))

    def beta(self, c: PIIClass) -> float:
        return self.loss_ratio(c) ** 0.5

    def rank(self, c: PIIClass) -> int:
        return self.priority.get(c.value, 99)

    def requires_parent(self, c: PIIClass) -> str | None:
        return self.classes.get(c.value, {}).get("require_parent")


def _allowlisted(plane: TextPlane, policy: Policy) -> list[tuple[int, int, str]]:
    out = []
    for name, pat in policy.allow:
        for m in pat.finditer(plane.text):
            out.append((m.start(), m.end(), name))
    return sorted(out)


class Arbiter:
    """Reduces overlapping RawSpans to a disjoint, ordered list of Decisions."""

    def __init__(self, policy: Policy):
        self.policy = policy

    def run(self, spans: list[RawSpan], plane: TextPlane) -> list[Decision]:
        p = self.policy
        spans = sorted(spans, key=lambda s: (s.start, -len(s)))
        decisions: list[Decision] = []

        allow = _allowlisted(plane, p)
        allow_iv = [(a, b) for a, b, _ in allow]
        allow_name = {(a, b): n for a, b, n in allow}

        def in_allowlist(s: RawSpan) -> str | None:
            for a, b in allow_iv:
                if a <= s.start and s.end <= b:
                    return allow_name[(a, b)]
            return None

        # ---- pass 1: threshold + allow-list -------------------------------
        candidates: list[RawSpan] = []
        for s in spans:
            hit = in_allowlist(s)
            if hit:
                decisions.append(Decision(s, "SUPPRESS", f"allowlist:{hit}"))
                continue
            tau = p.threshold(s.pii_class)
            if s.confidence >= tau:
                candidates.append(s)
            elif p.review["enabled"] and s.confidence >= tau - p.review["delta"]:
                decisions.append(Decision(s, "REVIEW", "below_threshold_in_review_band"))
            else:
                decisions.append(Decision(s, "SUPPRESS",
                                          f"below_threshold({s.confidence:.2f}<{tau:.2f})"))

        # ---- pass 2: parent requirement (PINCODE only inside ADDRESS) -----
        parents_by_class: dict[str, list[RawSpan]] = {}
        for s in candidates:
            parents_by_class.setdefault(s.pii_class.value, []).append(s)

        kept: list[RawSpan] = []
        for s in candidates:
            need = p.requires_parent(s.pii_class)
            if need:
                if any(par.contains(s) for par in parents_by_class.get(need, [])):
                    # Contained in its required parent: the parent is redacted as a
                    # unit, so this span informs the surrogate rather than acting.
                    decisions.append(Decision(s, "SUPPRESS", f"absorbed_by:{need}"))
                else:
                    decisions.append(Decision(s, "SUPPRESS", f"missing_parent:{need}"))
                continue
            kept.append(s)

        # ---- pass 3: overlap resolution -----------------------------------
        kept.sort(key=lambda s: (s.start, -len(s)))
        winners: list[RawSpan] = []
        for s in kept:
            if not winners or s.start >= winners[-1].end:
                winners.append(s)
                continue
            incumbent = winners[-1]
            if self._beats(s, incumbent):
                decisions.append(Decision(incumbent, "SUPPRESS",
                                          f"overlap_lost_to:{s.pii_class.value}"))
                winners[-1] = s
            else:
                decisions.append(Decision(s, "SUPPRESS",
                                          f"overlap_lost_to:{incumbent.pii_class.value}"))

        # Second-chance pass. Overlap resolution is greedy and left-to-right, so a
        # span that lost to a candidate which itself later lost can end up dropped
        # even though nothing in the final winner set overlaps it -- leaving PII
        # exposed that two separate recognizers had correctly found. Re-admit any
        # such span.
        wins = sorted(winners, key=lambda x: x.start)
        wstarts = [w.start for w in wins]

        def clashes(sp: RawSpan) -> bool:
            i = max(0, bisect.bisect_right(wstarts, sp.start) - 1)
            for w in wins[i:i + 3]:
                if sp.overlaps(w):
                    return True
            return False

        readmitted = 0
        for d in decisions:
            if d.action == "SUPPRESS" and d.reason.startswith("overlap_lost_to:"):
                if not clashes(d.span):
                    d.action = "REDACT"
                    d.reason = "readmitted_after_overlap_cascade"
                    winners.append(d.span)
                    wins = sorted(winners, key=lambda x: x.start)
                    wstarts = [w.start for w in wins]
                    readmitted += 1

        for s in winners:
            if not any(dd.span is s and dd.action == "REDACT" for dd in decisions):
                decisions.append(Decision(s, "REDACT", "threshold_met"))

        decisions.sort(key=lambda d: (d.span.start, d.span.end))
        return decisions

    def _beats(self, a: RawSpan, b: RawSpan) -> bool:
        """Resolution order: validator-backed > longer > higher confidence > priority."""
        av = bool(a.evidence.get("validator"))
        bv = bool(b.evidence.get("validator"))
        if av != bv:
            return av
        if len(a) != len(b):
            return len(a) > len(b)          # maximal span is strictly safer
        if abs(a.confidence - b.confidence) > 1e-9:
            return a.confidence > b.confidence
        return self.policy.rank(a.pii_class) < self.policy.rank(b.pii_class)


def assert_disjoint(decisions: list[Decision]) -> None:
    """G3.1 invariant. Overlapping REDACTs would corrupt the write-back."""
    red = sorted((d for d in decisions if d.action == "REDACT"),
                 key=lambda d: d.span.start)
    for x, y in zip(red, red[1:]):
        if x.span.end > y.span.start:
            raise AssertionError(
                f"overlapping REDACT decisions: {x.span.text!r} / {y.span.text!r}")
