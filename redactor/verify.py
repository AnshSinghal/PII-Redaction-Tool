"""T8 — Adversarial leak-back verification.

The evaluation harness measures the *detector* against a gold set. This measures
the *artifact* against reality. They fail independently: a span can be detected
correctly (counted as a true positive) and then not written back because a
run-splitting edge case dropped the edit. The evaluation would report perfect
recall on a leaking document.

So this module deliberately shares no code with the redactor. It re-extracts text
with its own regex-over-raw-XML path rather than reusing DocxIngestor, scans all
168 parts plus the raw archive bytes, and checks sub-token survivals -- because
`Kushal` surviving after `Kushal Subbayya Hegde` was partially replaced is still
a leak.
"""

from __future__ import annotations

import re
import unicodedata
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

_T = re.compile(rb"<w:(?:t|delText|instrText)(?:\s[^>]*)?>(.*?)</w:(?:t|delText|instrText)>|(<w:p[ >])", re.S)
_TAG = re.compile(rb"<[^>]+>")
_ENT = {"&amp;": "&", "&lt;": "<", "&gt;": ">", "&quot;": '"', "&apos;": "'"}


def _decode(b: bytes) -> str:
    s = b.decode("utf-8", "replace")
    for k, v in _ENT.items():
        s = s.replace(k, v)
    return s


def independent_text(path: str | Path) -> dict[str, str]:
    """Deliberately not DocxIngestor. Shared code shares bugs."""
    out: dict[str, str] = {}
    with zipfile.ZipFile(path) as z:
        for name in z.namelist():
            if not name.endswith(".xml") and not name.endswith(".rels"):
                continue
            raw = z.read(name)
            # A paragraph break must become a separator. Concatenating every
            # <w:t> in a part with no delimiter makes the last word of one
            # paragraph adjacent to the first word of the next, which fabricates
            # entity matches that no reader ever sees -- 61 phantom leaks on this
            # document before this was corrected.
            body = "".join(
                "\n" if m.group(2) else _decode(m.group(1))
                for m in _T.finditer(raw))
            attrs = _decode(_TAG.sub(b" ", raw))  # attribute + free text sweep
            out[name] = body + "\n" + attrs
    return out


def _norm(s: str) -> str:
    s = unicodedata.normalize("NFKC", s)
    return re.sub(r"\s+", " ", s).strip().casefold()


@dataclass
class Leak:
    value: str
    pii_class: str
    part: str
    match_kind: str


@dataclass
class LeakReport:
    leaks: list[Leak] = field(default_factory=list)
    partial: list[Leak] = field(default_factory=list)
    surfaces_scanned: list[str] = field(default_factory=list)
    checked_values: int = 0

    @property
    def verdict(self) -> str:
        return "PASS" if not self.leaks and not self.partial else "FAIL"


# Tokens that are legitimately shared between an original entity and ordinary
# prose, so their survival is not evidence of a leak.
_GENERIC = {
    "limited", "private", "trust", "family", "bank", "india", "indian", "company",
    "services", "capital", "securities", "wealth", "management", "international",
    "industrial", "park", "group", "holdings", "financial", "investment", "the",
    "and", "for", "our", "www", "com", "http", "https", "email", "mail", "office",
    "road", "street", "marg", "nagar", "house", "tower", "floor", "wing", "block",
    "maharashtra", "pune", "mumbai", "delhi", "bhopal", "state", "district",
    "http", "https", "example", "redacted", "investor", "relations", "contact",
}


def check(redacted: str | Path, values: dict[str, str],
          min_token: int = 5) -> LeakReport:
    """`values` maps an original PII string -> its class label."""
    rep = LeakReport()
    parts = independent_text(redacted)
    rep.surfaces_scanned = sorted(parts)

    haystacks = {name: _norm(txt) for name, txt in parts.items()}
    with zipfile.ZipFile(redacted) as z:
        raw_blob = b"".join(z.read(n) for n in z.namelist())
    raw_norm = _norm(raw_blob.decode("utf-8", "replace"))

    for original, cls in values.items():
        rep.checked_values += 1
        needle = _norm(original)
        if len(needle) < 4:
            continue
        for name, hay in haystacks.items():
            if needle in hay:
                rep.leaks.append(Leak(original, cls, name, "exact"))
                break
        else:
            if needle in raw_norm:
                rep.leaks.append(Leak(original, cls, "<raw-archive>", "raw_bytes"))
                continue
            # sub-token survival: partial replacement is still disclosure
            for tok in re.split(r"[\s.,@/_:\-]+", needle):
                if len(tok) < min_token or tok in _GENERIC or tok.isdigit():
                    continue
                for name, hay in haystacks.items():
                    if re.search(rf"(?<![a-z0-9]){re.escape(tok)}(?![a-z0-9])", hay):
                        rep.partial.append(Leak(original, cls, name,
                                                f"subtoken:{tok}"))
                        break
                else:
                    continue
                break
    return rep


def selftest(redacted: str | Path, known_value: str) -> bool:
    """G8.2 — a verifier that never fails is decoration.

    Re-injects a known original into a header part and asserts the checker
    reports FAIL. Without this, a silently broken verifier reports PASS forever.
    """
    import io
    import shutil
    import tempfile

    tmp = Path(tempfile.mkdtemp()) / "injected.docx"
    with zipfile.ZipFile(redacted) as zin:
        names = zin.namelist()
        target = next((n for n in names if n.startswith("word/header")), names[0])
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zout:
            for n in names:
                data = zin.read(n)
                if n == target:
                    data = data.replace(
                        b"</w:hdr>",
                        f"<w:p><w:r><w:t>{known_value}</w:t></w:r></w:p></w:hdr>"
                        .encode())
                zout.writestr(n, data)
        tmp.write_bytes(buf.getvalue())
    rep = check(tmp, {known_value: "PERSON"})
    shutil.rmtree(tmp.parent, ignore_errors=True)
    return rep.verdict == "FAIL"
