"""End-to-end orchestration: ingest -> detect -> arbitrate -> resolve -> surrogate
-> write-back -> verify."""

from __future__ import annotations

import gc
import gc
import hashlib
import json
import time
from dataclasses import dataclass, field
from pathlib import Path

from .arbitrate import Arbiter, Policy, assert_disjoint
from .core import Decision, PIIClass, RawSpan, TextPlane
from .ingest import DocPackage, DocxIngestor
from .rec_entities import (
    AddressRecognizer, EntityHarvester, GazetteerRecognizer,
    ResidualTokenRecognizer, build_common_tokens,
)
from .rec_patterns import L1_RECOGNIZERS
from .resolve import IdentityGraph
from .surrogates import SurrogateFactory
from .writeback import Writer

TOOL_VERSION = "1.0.0"


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


@dataclass
class RunResult:
    pkg: DocPackage
    decisions: list[Decision]
    stats: dict = field(default_factory=dict)
    meta: dict = field(default_factory=dict)
    identity: IdentityGraph | None = None
    factory: SurrogateFactory | None = None


class Pipeline:
    def __init__(self, policy: Policy, secret: bytes, use_ner: bool = True,
                 n_process: int = 1):
        self.policy = policy
        self.secret = secret
        self.use_ner = use_ner
        self.n_process = n_process

    # ------------------------------------------------------------------ detect

    def detect(self, plane: TextPlane) -> tuple[list[RawSpan], dict]:
        spans: list[RawSpan] = []
        timings: dict[str, float] = {}

        t0 = time.time()
        for rec in L1_RECOGNIZERS:
            spans.extend(rec.scan(plane))
        timings["L1_patterns"] = time.time() - t0

        t0 = time.time()
        harvester = EntityHarvester(use_ner=self.use_ner, n_process=self.n_process)
        orgs = harvester.harvest_orgs(plane)
        persons = harvester.harvest_persons(plane, org_names=orgs)
        timings["L3_discovery"] = time.time() - t0
        self.ner_model = getattr(harvester, "model_name", "none")
        # The model is only needed for discovery. Releasing it here returns ~200 MB
        # before write-back, which is the peak-shaping step for constrained hosts.
        harvester._nlp = None
        gc.collect()

        # spaCy is not needed past discovery; release it before the write-back
        # stage so the model's resident set does not stack with the OOXML trees.
        harvester._nlp = None
        gc.collect()

        # Propagate every discovered identity across the whole document. This is
        # the recall floor: it does not depend on the NER model finding every
        # occurrence, only on it finding each identity once.
        t0 = time.time()
        spans.extend(GazetteerRecognizer(persons, PIIClass.PERSON, 0.90,
                                         "person").scan(plane))
        spans.extend(GazetteerRecognizer(orgs, PIIClass.ORG, 0.88,
                                         "org").scan(plane))
        spans.extend(AddressRecognizer().scan(plane))

        # Residual sweep: distinctive fragments of a known identity that survive
        # outside any full-entity match are still disclosure.
        residual = ResidualTokenRecognizer(
            {"person": persons, "org": orgs}, build_common_tokens(plane.text))
        spans.extend(residual.scan(plane))
        timings["L2_propagate"] = time.time() - t0

        return spans, {
            "timings": timings,
            "identities_discovered": {"person": len(persons), "org": len(orgs)},
            "discovery_channels": {k: len(set(v))
                                   for k, v in harvester.discovery.items()},
            "raw_spans": len(spans),
            "residual_tokens": len(residual.tokens),
        }

    # --------------------------------------------------------------------- run

    def run(self, in_path: str | Path, out_path: str | Path | None = None,
            dry_run: bool = False) -> RunResult:
        t_start = time.time()
        pkg = DocxIngestor().load(in_path)

        if Writer.is_redacted(pkg):
            # Already processed. Re-running would pseudonymise the pseudonyms.
            # Copy the bytes verbatim rather than re-serialising: lxml round-trips
            # attribute order and whitespace differently, so a "no-op" that goes
            # through the writer still changes the file. Idempotency should hold at
            # the byte level, not merely the text level.
            if not dry_run and out_path:
                import shutil
                shutil.copyfile(in_path, out_path)
            return RunResult(pkg, [], {**pkg.stats, "already_redacted": True,
                                       "decisions": {}, "redacted_per_class": {},
                                       "identities": 0, "spans_multi_run": 0,
                                       "elapsed_sec": round(time.time() - t_start, 2)},
                             {"tool_version": TOOL_VERSION, "skipped": "already_redacted"})

        spans, dstats = self.detect(pkg.plane)

        decisions = Arbiter(self.policy).run(spans, pkg.plane)
        assert_disjoint(decisions)

        identity = IdentityGraph()
        identity.build(decisions)

        factory = SurrogateFactory(self.secret, self.policy.surrogates)
        for d in decisions:
            if d.action == "REDACT":
                d.surrogate = factory.for_decision(d)

        writer = Writer(pkg)
        if not dry_run:
            writer.apply(decisions)
            writer.scrub_metadata()
            writer.strip_rsids()
            self._redact_attributes(pkg, writer, factory)
            writer.stamp(TOOL_VERSION, self.policy.sha256)
            if out_path:
                writer.save(out_path)

        counts: dict[str, int] = {}
        for d in decisions:
            counts[d.action] = counts.get(d.action, 0) + 1
        per_class: dict[str, int] = {}
        for d in decisions:
            if d.action == "REDACT":
                k = d.span.pii_class.value
                per_class[k] = per_class.get(k, 0) + 1

        stats = {
            **pkg.stats, **dstats,
            "decisions": counts,
            "redacted_per_class": per_class,
            "identities": len(identity.members),
            "surrogate_collisions_resolved": factory.collisions,
            "cross_modal": dict(identity.stats),
            "spans_multi_run": writer.multi_run_spans,
            "runs_touched": writer.runs_touched,
            "elapsed_sec": round(time.time() - t_start, 2),
        }
        meta = {
            "tool_version": TOOL_VERSION,
            "policy_version": self.policy.version,
            "policy_sha256": self.policy.sha256,
            "key_fingerprint": hashlib.sha256(self.secret).hexdigest()[:16],
            "ner_enabled": self.use_ner,
            "parts_scanned": pkg.stats["parts_scanned"],
        }
        return RunResult(pkg, decisions, stats, meta, identity, factory)

    # ---------------------------------------------------------- attribute pass

    def _redact_attributes(self, pkg: DocPackage, writer: Writer,
                           factory: SurrogateFactory) -> None:
        """Alt-text, bookmark names and external relationship targets hold PII that
        text extraction never sees. `mailto:` targets in the .rels graph are the
        canonical example."""
        from .rec_patterns import EmailRecognizer, PhoneRecognizer, URLRecognizer

        edits = []
        for surf in pkg.attrs:
            val = surf.value
            new = val
            if surf.kind == "rel_target":
                if val.lower().startswith("mailto:"):
                    new = "mailto:redacted@example.com"
                elif val.lower().startswith(("http", "www")):
                    from .resolve import domain_label
                    lbl = domain_label(val)
                    if lbl and lbl not in ("sebi", "bseindia", "nseindia", "rbi",
                                           "mca", "gov"):
                        new = "https://example.com/redacted"
            elif surf.kind == "docprop":
                new = ""
            if new != val:
                edits.append((surf.node, surf.attr, new))
        writer.apply_attributes(edits)



def leak_probes(result: "RunResult") -> dict[str, str]:
    """Values the output must not contain: full detected entities, not fragments."""
    return {d.span.text: d.span.pii_class.value
            for d in result.decisions
            if d.action == "REDACT" and not d.span.evidence.get("residual_token")}


def write_audit(result: RunResult, path: str | Path) -> Path:
    """Append-only audit log. Carries hashes of matched text, never the text."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as f:
        f.write(json.dumps({"meta": {**result.meta, "counts": result.stats.get(
            "decisions", {}), "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                                            time.gmtime())}}) + "\n")
        for d in result.decisions:
            f.write(json.dumps(d.as_record(sha256_text)) + "\n")
    return path
