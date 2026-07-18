"""T5 — Write-back into the OOXML package.

Detection quality is irrelevant if the output is corrupt or if the original
survives in a part that was never rewritten. This module owns document fidelity.

Two decisions worth stating plainly:

1. **Reverse-order application.** Edits are applied from the highest offset down,
   so offsets to the left stay valid as replacement lengths change.

2. **Run-spanning replacement writes the whole surrogate into the first run and
   empties the rest.** For an entity split across runs with different formatting,
   the surrogate inherits the first run's formatting. Intra-entity formatting
   variation is therefore lost. The alternative -- proportional redistribution
   across runs -- is materially more complex and fails unpredictably when the
   surrogate and original differ in length, which is the normal case. A uniformly
   formatted pseudonym is a cosmetic artifact; a mangled run structure is a
   corrupt document. We take the cosmetic hit deliberately.
"""

from __future__ import annotations

import re
import zipfile
from pathlib import Path

from lxml import etree

from .core import Decision
from .ingest import DocPackage

XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
FIXED_TS = (1980, 1, 1, 0, 0, 0)   # deterministic archives -> reproducible builds


class Writer:
    def __init__(self, pkg: DocPackage):
        self.pkg = pkg
        self.applied = 0
        self.runs_touched = 0
        self.multi_run_spans = 0

    # ------------------------------------------------------------------ text

    def apply(self, decisions: list[Decision]) -> None:
        red = [d for d in decisions
               if d.action == "REDACT" and d.surrogate is not None]
        # Highest offset first: keeps left-hand offsets valid as lengths change.
        red.sort(key=lambda d: d.span.start, reverse=True)

        for d in red:
            slices = self.pkg.plane.span_runs(d.span.start, d.span.end)
            if not slices:
                continue
            if len(slices) > 1:
                self.multi_run_spans += 1
            # Phantom layout runs (<w:tab/>, <w:br/>) have no editable text node.
            # The surrogate goes into the first *editable* slice; the layout
            # element itself is left in place, since it is only whitespace.
            editable = [i for i, (r, _, _) in enumerate(slices) if r.node is not None]
            first = editable[0] if editable else None
            for i, (run, lo, hi) in enumerate(slices):
                node = run.node
                if node is None:
                    continue
                cur = node.text or ""
                lo_c, hi_c = min(lo, len(cur)), min(hi, len(cur))
                repl = d.surrogate if i == first else ""
                node.text = cur[:lo_c] + repl + cur[hi_c:]
                self._fix_space(node)
                self.runs_touched += 1
            self.applied += 1

    @staticmethod
    def _fix_space(node) -> None:
        """`xml:space="preserve"` is significant. Dropping it makes Word collapse
        leading/trailing whitespace and silently reflow the paragraph."""
        t = node.text or ""
        if t != t.strip():
            node.set(XML_SPACE, "preserve")

    # ------------------------------------------------------- attribute surfaces

    def apply_attributes(self, edits: list[tuple[object, str, str]]) -> None:
        """Alt-text, bookmark names, hyperlink targets, docProps."""
        for node, attr, value in edits:
            if attr == "#text":
                node.text = value
            else:
                node.set(attr, value)
            self.applied += 1

    def scrub_metadata(self) -> int:
        """Author and Company survive text redaction and are a classic leak.
        Overwritten unconditionally, whether or not they currently hold a value."""
        n = 0
        for part in ("docProps/core.xml", "docProps/app.xml"):
            tree = self.pkg.trees.get(part)
            if tree is None:
                continue
            for el in tree.getroot().iter():
                tag = etree.QName(el).localname if isinstance(el.tag, str) else ""
                if tag in ("creator", "lastModifiedBy", "Company", "Manager",
                           "title", "subject", "keywords", "description",
                           "contentStatus"):
                    if el.text:
                        el.text = ""
                        n += 1
        return n

    def strip_rsids(self) -> int:
        """Revision-save IDs fingerprint editing sessions and can correlate
        documents back to an author's machine."""
        tree = self.pkg.trees.get("word/settings.xml")
        if tree is None:
            return 0
        root = tree.getroot()
        n = 0
        for el in list(root.iter(f"{{{W}}}rsids")):
            el.getparent().remove(el)
            n += 1
        return n

    # ------------------------------------------------------------------ save

    MARKER = "redactor:redacted"

    def stamp(self, tool_version: str, policy_sha: str) -> None:
        """Mark the artifact as already redacted.

        Surrogates are, by design, indistinguishable from real entities -- that is
        what makes the output usable. So a second pass would happily re-pseudonymise
        "Peter Parker" into "Aarav Nair", and redact(redact(x)) != redact(x). The
        marker makes idempotency explicit rather than accidental.
        """
        tree = self.pkg.trees.get("docProps/core.xml")
        if tree is None:
            return
        root = tree.getroot()
        cat = etree.SubElement(
            root, "{http://schemas.openxmlformats.org/package/2006/"
                  "metadata/core-properties}category")
        cat.text = f"{self.MARKER};tool={tool_version};policy={policy_sha[:12]}"

    @staticmethod
    def is_redacted(pkg) -> bool:
        tree = pkg.trees.get("docProps/core.xml")
        if tree is None:
            return False
        for el in tree.getroot().iter():
            if el.text and Writer.MARKER in el.text:
                return True
        return False

    def save(self, out_path: str | Path) -> Path:
        out_path = Path(out_path)
        serialized: dict[str, bytes] = dict(self.pkg.parts)
        for name, tree in self.pkg.trees.items():
            serialized[name] = etree.tostring(
                tree.getroot(), xml_declaration=True, encoding="UTF-8",
                standalone=True)

        # Fresh archive, never an in-place member rewrite: updating a ZIP member
        # in place can leave the original bytes recoverable in the file.
        order = ["[Content_Types].xml"] + [
            n for n in serialized if n != "[Content_Types].xml"]
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as z:
            for name in order:
                if name not in serialized:
                    continue
                info = zipfile.ZipInfo(name, date_time=FIXED_TS)
                info.compress_type = (zipfile.ZIP_STORED
                                      if name == "[Content_Types].xml"
                                      else zipfile.ZIP_DEFLATED)
                info.external_attr = 0o600 << 16
                z.writestr(info, serialized[name])
        return out_path


def structural_parity(original: str | Path, redacted: str | Path) -> dict:
    """G5.2 — nothing dropped. Compares part, paragraph, table and run counts."""
    def census(p):
        c = {"parts": 0, "paragraphs": 0, "tables": 0, "runs": 0,
             "headers": 0, "footers": 0, "media": 0}
        with zipfile.ZipFile(p) as z:
            c["parts"] = len(z.namelist())
            for n in z.namelist():
                if n.startswith("word/header"):
                    c["headers"] += 1
                elif n.startswith("word/footer"):
                    c["footers"] += 1
                elif n.startswith("word/media/"):
                    c["media"] += 1
                if n.endswith(".xml") and n.startswith("word/"):
                    x = z.read(n)
                    c["paragraphs"] += x.count(b"<w:p>") + x.count(b"<w:p ")
                    c["tables"] += x.count(b"<w:tbl>")
                    c["runs"] += len(re.findall(rb"<w:t[ >]", x))
        return c

    a, b = census(original), census(redacted)
    return {k: {"original": a[k], "redacted": b[k], "delta": b[k] - a[k]}
            for k in a}
