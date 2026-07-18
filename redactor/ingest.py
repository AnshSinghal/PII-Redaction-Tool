"""T1 — Ingestion and the Coordinate-Mapped Text Plane.

Reads every part of the OOXML package, not just word/document.xml. This document
has 168 parts: 1 body, 75 headers, 74 footers, 8 media, 10 other. A tool that
reads only the body misses 149 parts, and in the general case that is a leak.

Two surfaces are produced:
  * the TextPlane   -- <w:t> / <w:delText> element text, flattened with a coordinate map
  * AttributeSurface-- text living in XML attributes (image alt-text, bookmark names,
                       hyperlink targets in .rels, docProps metadata). Invisible to
                       naive text extraction and a classic leak vector.
"""

from __future__ import annotations

import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from lxml import etree

from .core import CELL_SEP, PARA_SEP, Coordinate, RunRef, TextPlane

W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
WP = "http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing"
A = "http://schemas.openxmlformats.org/drawingml/2006/main"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
CP = "http://schemas.openxmlformats.org/package/2006/metadata/core-properties"
DC = "http://purl.org/dc/elements/1.1/"
EP = "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"

# <w:instrText> holds Word field instructions -- including
#   HYPERLINK "mailto:cs.connect@kshinternational.com"
# This document has 117 of them. It reports zero <w:hyperlink> elements because it
# uses the older field-code mechanism, so a tool that looks only for <w:hyperlink>
# (as our own reconnaissance initially did) sees a clean document and leaks every
# address. Field codes are read into the plane and isolated by cell sentinels so
# their syntax cannot merge with surrounding prose.
TEXT_TAGS = {f"{{{W}}}t", f"{{{W}}}delText", f"{{{W}}}instrText"}
FIELD_TAGS = {f"{{{W}}}instrText"}

# Layout elements that render as whitespace but are NOT text nodes. Omitting them
# concatenates the runs on either side: "<w:t>Rajesh</w:t><w:tab/><w:t>Kushal
# Hegde</w:t>" flattens to "RajeshKushal Hegde", which matches no gazetteer entry,
# and the name silently survives redaction. They are emitted into the plane as
# read-only phantom runs (node=None) so offsets stay faithful to what a reader sees.
LAYOUT_CHARS = {
    f"{{{W}}}tab": "\t", f"{{{W}}}br": "\n", f"{{{W}}}cr": "\n",
    f"{{{W}}}noBreakHyphen": "-", f"{{{W}}}softHyphen": "",
}
XML_SPACE = "{http://www.w3.org/XML/1998/namespace}space"


@dataclass(slots=True)
class AttributeSurface:
    """Text held in an XML attribute rather than an element body."""

    part: str
    kind: str  # "alt_text" | "bookmark" | "rel_target" | "docprop"
    node: object
    attr: str
    value: str


@dataclass(slots=True)
class DocPackage:
    """The mutable in-memory package. Write-back edits these trees, then repacks."""

    path: Path
    parts: dict[str, bytes]  # every part, verbatim
    trees: dict[str, etree._ElementTree]  # parsed XML parts we may edit
    plane: TextPlane
    attrs: list[AttributeSurface] = field(default_factory=list)
    stats: dict = field(default_factory=dict)


def _ordered_parts(names: list[str]) -> list[str]:
    """Deterministic traversal order, so plane offsets are stable across runs."""

    def key(n: str) -> tuple:
        if n == "word/document.xml":
            return (0, 0, n)
        if n.startswith("word/header"):
            return (1, _num(n), n)
        if n.startswith("word/footer"):
            return (2, _num(n), n)
        if n.startswith("word/footnotes") or n.startswith("word/endnotes"):
            return (3, 0, n)
        if n.startswith("word/comments"):
            return (4, 0, n)
        return (9, 0, n)

    def _num(n: str) -> int:
        d = "".join(c for c in n if c.isdigit())
        return int(d) if d else 0

    return sorted(names, key=key)


class DocxIngestor:
    """Builds a TextPlane + coordinate map from a .docx package."""

    def load(self, path: str | Path) -> DocPackage:
        path = Path(path)
        parts: dict[str, bytes] = {}
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                # zip-slip / symlink hardening: third-party documents are untrusted
                if info.filename.startswith("/") or ".." in info.filename:
                    raise ValueError(f"unsafe path in archive: {info.filename}")
                if (info.external_attr >> 16) & 0o170000 == 0o120000:
                    continue  # symlink entry
                parts[info.filename] = z.read(info)

        trees: dict[str, etree._ElementTree] = {}
        text_parts = [
            n for n in parts
            if n.startswith("word/") and n.endswith(".xml")
            and not n.startswith("word/_rels")
            and n.split("/")[-1].split(".")[0].rstrip("0123456789") in {
                "document", "header", "footer", "footnotes", "endnotes", "comments",
            }
        ]

        chunks: list[str] = []
        runs: list[RunRef] = []
        para_bounds: list[tuple[int, int]] = []
        cell_header: dict[int, str] = {}
        attrs: list[AttributeSurface] = []
        cursor = 0

        for part in _ordered_parts(text_parts):
            tree = etree.fromstring(parts[part]).getroottree()
            trees[part] = tree
            cursor = self._walk_part(
                part, tree.getroot(), chunks, runs, para_bounds, cell_header,
                attrs, cursor,
            )

        # Attribute surfaces outside the text parts
        self._collect_rel_targets(parts, trees, attrs)
        self._collect_docprops(parts, trees, attrs)

        # Parts held as parsed trees no longer need their original bytes: save()
        # re-serialises from the tree. On this document that is ~12 MB of duplicate
        # XML held for the whole run.
        for name in trees:
            if name in parts and name.startswith("word/") and name.endswith(".xml"):
                parts[name] = b""

        plane = TextPlane("".join(chunks), runs, para_bounds, cell_header)
        stats = {
            "parts_total": len(parts),
            "parts_scanned": len(text_parts),
            "runs": len(runs),
            "paragraphs": len(para_bounds),
            "plane_chars": len(plane),
            "attribute_surfaces": len(attrs),
        }
        return DocPackage(path, parts, trees, plane, attrs, stats)

    # ------------------------------------------------------------------ walking

    def _walk_part(self, part, root, chunks, runs, para_bounds, cell_header,
                   attrs, cursor) -> int:
        state = {"para": -1, "run": -1, "tbl": -1, "row": -1, "cell": -1,
                 "tbl_stack": [], "cursor": cursor, "cell_first_row": {}}

        def emit(s: str) -> None:
            chunks.append(s)
            state["cursor"] += len(s)

        def visit(el) -> None:
            tag = el.tag if isinstance(el.tag, str) else ""

            if tag == f"{{{W}}}tbl":
                state["tbl"] += 1
                state["tbl_stack"].append((state["tbl"], state["row"], state["cell"]))
                state["row"] = -1
                for ch in el:
                    visit(ch)
                state["tbl"], state["row"], state["cell"] = state["tbl_stack"].pop()
                return

            if tag == f"{{{W}}}tr":
                state["row"] += 1
                state["cell"] = -1
                for ch in el:
                    visit(ch)
                return

            if tag == f"{{{W}}}tc":
                state["cell"] += 1
                start = state["cursor"]
                for ch in el:
                    visit(ch)
                # Row 0 supplies the column header used by the context scorer
                if state["row"] == 0 and state["tbl"] >= 0:
                    txt = "".join(chunks)[start:state["cursor"]]
                    hdr = txt.replace(PARA_SEP, " ").replace(CELL_SEP, " ").strip()
                    if hdr:
                        cell_header[hash((part, state["tbl"], state["cell"]))] = hdr[:60]
                emit(CELL_SEP)
                return

            if tag == f"{{{W}}}p":
                state["para"] += 1
                p_start = state["cursor"]
                for ch in el:
                    visit(ch)
                emit(PARA_SEP)
                para_bounds.append((p_start, state["cursor"]))
                return

            if tag in TEXT_TAGS:
                state["run"] += 1
                txt = el.text or ""
                if txt and tag in FIELD_TAGS:
                    emit(CELL_SEP)
                if txt:
                    tp = None
                    if state["tbl_stack"] or state["tbl"] >= 0:
                        tp = (state["tbl"], state["row"], state["cell"])
                    coord = Coordinate(part, state["para"], state["run"], 0, tp)
                    runs.append(RunRef(coord, state["cursor"], len(txt), el))
                    emit(txt)
                    if tag in FIELD_TAGS:
                        emit(CELL_SEP)
                return

            if tag in LAYOUT_CHARS:
                ch = LAYOUT_CHARS[tag]
                if ch:
                    tp = (state["tbl"], state["row"], state["cell"]) if state["tbl"] >= 0 else None
                    coord = Coordinate(part, state["para"], state["run"], 0, tp)
                    runs.append(RunRef(coord, state["cursor"], len(ch), None))
                    emit(ch)
                return

            # Attribute-valued surfaces: invisible to text extraction, still PII.
            if tag == f"{{{WP}}}docPr" or tag == f"{{{A}}}cNvPr":
                for a in ("descr", "name", "title"):
                    v = el.get(a)
                    if v and v.strip():
                        attrs.append(AttributeSurface(part, "alt_text", el, a, v))
            elif tag == f"{{{W}}}bookmarkStart":
                v = el.get(f"{{{W}}}name")
                if v and v not in ("_GoBack",):
                    attrs.append(AttributeSurface(part, "bookmark", el, f"{{{W}}}name", v))

            for ch in el:
                visit(ch)

        visit(root)
        return state["cursor"]

    # -------------------------------------------------------- attribute surfaces

    def _collect_rel_targets(self, parts, trees, attrs) -> None:
        """mailto: and issuer URLs hide in relationship targets, not in the text."""
        for name in list(parts):
            if not name.endswith(".rels"):
                continue
            tree = etree.fromstring(parts[name]).getroottree()
            trees[name] = tree
            for rel in tree.getroot():
                t = rel.get("Target") or ""
                if rel.get("TargetMode") == "External" and t:
                    attrs.append(AttributeSurface(name, "rel_target", rel, "Target", t))

    def _collect_docprops(self, parts, trees, attrs) -> None:
        """Author, lastModifiedBy, Company, Manager. Overwritten unconditionally."""
        for name, fields in (
            ("docProps/core.xml", [f"{{{DC}}}creator", f"{{{DC}}}title",
                                   f"{{{DC}}}subject", f"{{{CP}}}lastModifiedBy",
                                   f"{{{CP}}}keywords"]),
            ("docProps/app.xml", [f"{{{EP}}}Company", f"{{{EP}}}Manager"]),
        ):
            if name not in parts:
                continue
            tree = etree.fromstring(parts[name]).getroottree()
            trees[name] = tree
            for f in fields:
                for el in tree.getroot().iter(f):
                    if el.text and el.text.strip():
                        attrs.append(AttributeSurface(name, "docprop", el, "#text", el.text))


def reassemble(pkg: DocPackage) -> dict[str, str]:
    """Rebuild each part's visible text from the coordinate map alone.

    Used by the round-trip test: if this does not reproduce the source text
    exactly, the map is wrong and every downstream guarantee is void.
    """
    out: dict[str, list[str]] = {}
    for r in pkg.plane.runs():
        if r.node is None:      # phantom layout run, no backing text node
            continue
        out.setdefault(r.coord.part, []).append(r.node.text or "")
    return {k: "".join(v) for k, v in out.items()}
