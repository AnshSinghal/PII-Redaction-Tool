"""Command-line interface.

Exit codes are distinct because they have different on-call responses:
  0 clean · 1 usage · 2 leak detected · 3 fidelity gate failed · 4 policy error
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path

from .arbitrate import Policy
from .evaluate import build_canary, evaluate_canary
from .pipeline import Pipeline, leak_probes, write_audit
from .verify import check, selftest
from .writeback import structural_parity

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "policy" / "default.yaml"


def _secret(args) -> bytes:
    if args.key_file:
        return Path(args.key_file).read_bytes()
    env = os.environ.get("REDACTOR_KEY")
    if env:
        return env.encode()
    # Demo fallback. Production keys live in KMS; see THREAT_MODEL.md.
    sys.stderr.write(
        "warning: no --key-file or REDACTOR_KEY; using the built-in demo key. "
        "Surrogates are reproducible but NOT secret.\n")
    return b"demo-key-not-for-production-use-0001"


def cmd_run(args) -> int:
    policy = Policy.load(args.policy)
    pipe = Pipeline(policy, _secret(args), use_ner=not args.no_ner)
    res = pipe.run(args.input, None if args.dry_run else args.output,
                   dry_run=args.dry_run)

    print(f"parts scanned      : {res.stats['parts_scanned']} of "
          f"{res.stats['parts_total']}")
    print(f"plane characters   : {res.stats['plane_chars']:,}")
    print(f"identities resolved: {res.stats['identities']}")
    print(f"decisions          : {res.stats['decisions']}")
    print(f"redacted per class : {res.stats['redacted_per_class']}")
    print(f"multi-run spans    : {res.stats['spans_multi_run']} "
          f"(naive run-local replacement would miss these)")
    print(f"cross-modal links  : {res.stats['cross_modal']}")
    print(f"elapsed            : {res.stats['elapsed_sec']}s")

    if args.audit:
        write_audit(res, args.audit)
        print(f"audit log          : {args.audit}")
    if args.dry_run:
        return 0

    parity = structural_parity(args.input, args.output)
    broken = {k: v for k, v in parity.items() if v["delta"] != 0}
    if broken:
        print(f"FIDELITY GATE FAILED: {broken}", file=sys.stderr)
        return 3
    print("fidelity gate      : PASS (parts, paragraphs, tables, runs, "
          "headers, footers, media all preserved)")

    if args.fail_on_leak:
        rep = check(args.output, leak_probes(res))
        print(f"leak gate          : {rep.verdict} "
              f"(exact={len(rep.leaks)}, partial={len(rep.partial)}, "
              f"surfaces={len(rep.surfaces_scanned)})")
        if rep.leaks:
            for l in rep.leaks[:10]:
                print(f"   LEAK [{l.pii_class}] {l.value[:60]!r} in {l.part}",
                      file=sys.stderr)
            return 2
    print(f"output             : {args.output}")
    return 0


def cmd_verify(args) -> int:
    probes = json.loads(Path(args.probes).read_text()) if args.probes else {}
    rep = check(args.input, probes)
    print(f"verdict={rep.verdict} exact={len(rep.leaks)} "
          f"partial={len(rep.partial)} surfaces={len(rep.surfaces_scanned)}")
    for l in rep.leaks[:20]:
        print(f"  LEAK [{l.pii_class}] {l.value[:70]!r} in {l.part}")
    return 0 if rep.verdict == "PASS" else 2


def cmd_canary(args) -> int:
    man = build_canary(args.input, args.output)
    Path(args.manifest).write_text(json.dumps(man, indent=1))
    pos = sum(1 for m in man if m["is_positive"])
    print(f"injected {len(man)} canaries ({pos} positive, {len(man)-pos} decoy, "
          f"{sum(1 for m in man if m['fragmented'])} run-fragmented) -> "
          f"{args.output}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser("redactor", description="PII redaction for DOCX")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="redact a document")
    r.add_argument("input")
    r.add_argument("-o", "--output", default="redacted.docx")
    r.add_argument("--policy", default=str(DEFAULT_POLICY))
    r.add_argument("--key-file")
    r.add_argument("--audit")
    r.add_argument("--dry-run", action="store_true")
    r.add_argument("--no-ner", action="store_true",
                   help="disable the statistical NER layer (faster; the "
                        "gazetteer recall floor still applies)")
    r.add_argument("--fail-on-leak", action="store_true", default=True)
    r.set_defaults(fn=cmd_run)

    v = sub.add_parser("verify", help="independent leak check on an output file")
    v.add_argument("input")
    v.add_argument("--probes", help="JSON map of original value -> class")
    v.set_defaults(fn=cmd_verify)

    c = sub.add_parser("canary", help="build a canary corpus")
    c.add_argument("input")
    c.add_argument("-o", "--output", default="canary.docx")
    c.add_argument("--manifest", default="canary_truth.json")
    c.set_defaults(fn=cmd_canary)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    raise SystemExit(main())
