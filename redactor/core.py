"""Core data model. Every component in the pipeline speaks these types.

The load-bearing idea: detection happens on a flat unicode `TextPlane`, but every
offset in that plane maps back to an exact `(part, paragraph, run, char)` coordinate
inside the OOXML package. Detection is easy on flat text and impossible on 2-character
runs; write-back is only correct with coordinates. The map is the bridge.
"""

from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Iterator, Literal, Protocol

# Sentinels injected into the plane so NER does not run sentences together across
# structural boundaries. Single characters, so they cost exactly one offset each.
# Private Use Area, deliberately: \x1e/\x1f are Unicode-whitespace, so `\\s` in a
# recognizer pattern would silently match across a paragraph boundary and produce
# spans like "December 15,<SEP>2025". PUA codepoints are neither \\s nor \\w, so they
# act as a hard barrier that no pattern crosses by accident.
PARA_SEP = "\ue000"  # between paragraphs
CELL_SEP = "\ue001"  # between table cells


class PIIClass(str, Enum):
    # Mandated by the brief
    PERSON = "PERSON"
    EMAIL = "EMAIL"
    PHONE = "PHONE"
    ORG = "ORG"
    ADDRESS = "ADDRESS"
    SSN = "SSN"
    CREDIT_CARD = "CREDIT_CARD"
    DOB = "DOB"
    IP_ADDRESS = "IP_ADDRESS"
    # India-specific extensions (see DECISIONS.md)
    DIN = "DIN"
    PAN = "PAN"
    AADHAAR = "AADHAAR"
    CIN = "CIN"
    URL = "URL"
    PINCODE = "PINCODE"


Action = Literal["REDACT", "SUPPRESS", "REVIEW"]


@dataclass(frozen=True, slots=True)
class Coordinate:
    """Location of a character inside the OOXML package."""

    part: str  # "word/document.xml" | "word/header3.xml" | ...
    para_idx: int  # index of the <w:p> within the part
    run_idx: int  # index of the <w:t> within the part
    char_idx: int  # offset within that run's text
    table_path: tuple[int, ...] | None = None  # (tbl, row, cell) if inside a table


@dataclass(frozen=True, slots=True)
class RawSpan:
    """A candidate PII span proposed by one recognizer. Half-open [start, end)."""

    start: int
    end: int
    text: str
    pii_class: PIIClass
    confidence: float
    recognizer: str
    evidence: dict = field(default_factory=dict, compare=False)

    def __len__(self) -> int:
        return self.end - self.start

    def overlaps(self, other: "RawSpan") -> bool:
        return self.start < other.end and other.start < self.end

    def contains(self, other: "RawSpan") -> bool:
        return self.start <= other.start and other.end <= self.end

    def with_conf(self, c: float, note: str = "") -> "RawSpan":
        ev = dict(self.evidence)
        if note:
            ev.setdefault("context_notes", []).append(note)
        return RawSpan(self.start, self.end, self.text, self.pii_class,
                       max(0.0, min(1.0, c)), self.recognizer, ev)


@dataclass(slots=True)
class Decision:
    """The arbiter's verdict on a span, plus the surrogate that will replace it."""

    span: RawSpan
    action: Action
    reason: str
    identity_key: str | None = None
    surrogate: str | None = None

    def as_record(self, hash_fn) -> dict:
        """Audit record. Carries a hash of the matched text, never the text itself."""
        return {
            "start": self.span.start,
            "end": self.span.end,
            "text_sha256": hash_fn(self.span.text),
            "pii_class": self.span.pii_class.value,
            "confidence": round(self.span.confidence, 4),
            "recognizer": self.span.recognizer,
            "action": self.action,
            "reason": self.reason,
            "identity_key": self.identity_key,
            "evidence": {k: v for k, v in self.span.evidence.items() if k != "raw"},
        }


@dataclass(slots=True)
class RunRef:
    """One <w:t> element: where it lives, and its slice of the plane."""

    coord: Coordinate
    plane_start: int
    length: int
    node: object = None  # lxml element, attached during ingest

    @property
    def plane_end(self) -> int:
        return self.plane_start + self.length


class TextPlane:
    """Immutable flat text + a bijective map back into the package.

    Immutability is an invariant, not a style choice: normalising the plane
    (en-dash, NBSP, smart quotes) would break the offset bijection because
    normalisation is not length-preserving. Recognizers that want a normalised
    view build one with its own translation table.
    """

    __slots__ = ("_text", "_runs", "_starts", "_para_bounds", "_cell_header",
                 "_frozen", "_soft")

    def __init__(self, text: str, runs: list[RunRef],
                 para_bounds: list[tuple[int, int]],
                 cell_header: dict[int, str] | None = None):
        self._text = text
        self._runs = runs
        self._starts = [r.plane_start for r in runs]
        self._para_bounds = para_bounds
        self._cell_header = cell_header or {}
        self._soft = None
        self._frozen = True

    def __setattr__(self, name, value):
        if getattr(self, "_frozen", False):
            raise AttributeError("TextPlane is immutable")
        object.__setattr__(self, name, value)

    @property
    def text(self) -> str:
        return self._text

    @property
    def soft_text(self) -> str:
        """The plane with paragraph sentinels relaxed to spaces.

        A <w:p> break inside a table cell is often a *visual* line wrap, not a
        semantic boundary: "EVEREST" and "FAMILY TRUST" occupy two paragraphs of
        one cell, and a reader sees a single entity name. Hard sentinels are right
        for pattern recognizers -- they are what stopped "December 15,<SEP>2025"
        being read as one date -- but wrong for exact-match gazetteer lookup.

        PARA_SEP is exactly one character, so this substitution is
        length-preserving and every offset remains valid against the same
        coordinate map. Cell sentinels stay hard.
        """
        if self._soft is None:
            object.__setattr__(self, "_soft", self._text.replace(PARA_SEP, " "))
        return self._soft

    def __len__(self) -> int:
        return len(self._text)

    def _run_index_at(self, off: int) -> int:
        i = bisect.bisect_right(self._starts, off) - 1
        if i < 0 or i >= len(self._runs):
            raise IndexError(f"offset {off} outside plane")
        return i

    def coord_at(self, off: int) -> Coordinate:
        r = self._runs[self._run_index_at(off)]
        c = r.coord
        return Coordinate(c.part, c.para_idx, c.run_idx,
                          c.char_idx + (off - r.plane_start), c.table_path)

    def span_runs(self, start: int, end: int) -> list[tuple[RunRef, int, int]]:
        """Decompose a plane span into per-run (run, local_start, local_end) slices.

        This is what makes run-spanning replacement possible. An entity split
        across 5 runs comes back as 5 slices, each independently addressable.
        """
        out: list[tuple[RunRef, int, int]] = []
        i = self._run_index_at(start)
        while i < len(self._runs) and self._runs[i].plane_start < end:
            r = self._runs[i]
            lo = max(start, r.plane_start) - r.plane_start
            hi = min(end, r.plane_end) - r.plane_start
            if hi > lo:
                out.append((r, lo, hi))
            i += 1
        return out

    def context(self, start: int, end: int, window: int = 60) -> str:
        lo = max(0, start - window)
        hi = min(len(self._text), end + window)
        return self._text[lo:hi]

    def left_context(self, start: int, window: int = 60) -> str:
        return self._text[max(0, start - window):start]

    def paragraph_at(self, off: int) -> tuple[int, int]:
        i = bisect.bisect_right([p[0] for p in self._para_bounds], off) - 1
        return self._para_bounds[max(0, i)]

    def table_header_for(self, off: int) -> str | None:
        """Column header of the table cell containing this offset.

        This is what turns a 50%-precision DIN rule into a usable one: real DINs
        sit under a column literally headed 'DIN'; the false positives are phone
        fragments in running prose.
        """
        r = self._runs[self._run_index_at(off)]
        if r.coord.table_path is None:
            return None
        tbl, _row, cell = r.coord.table_path
        return self._cell_header.get(hash((r.coord.part, tbl, cell)))

    def runs(self) -> Iterator[RunRef]:
        return iter(self._runs)


class Recognizer(Protocol):
    """Adding a new PII type means implementing this and registering it. Nothing else."""

    pii_class: PIIClass
    version: str

    def scan(self, plane: TextPlane) -> Iterable[RawSpan]: ...
