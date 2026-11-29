# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Low-allocation built-ins HL7 v2 parser (ADR 0054) — the engine's only tolerant HL7 parser.

This module reimplements python-hl7's *tolerant* parse over native ``dict``/``list``/``str``
with **no per-node custom classes**, so the parsed representation stops contending under
free-threading (ADR 0053 WS3: per-instance refcounting + shared type objects serialize across
threads). It backs the :class:`~messagefoundry.parsing.peek.Peek` and
:class:`~messagefoundry.parsing.message.Message` API **byte-for-byte** as python-hl7 0.4.5 did — see
the ADR's preserved contract. python-hl7 itself is retired: ``tests/golden/python_hl7_oracle.json``
records its answers, and ``tests/test_builtin_hl7_parity.py`` holds this module to them. It is
**pure** (no I/O, engine state, or DB).

Data model (a plain built-in structure)::

    ParsedMessage = {
        "_lazy": {index: raw line},  # first, read before segments (_ensure_split, clone)
        "segments": [ {"id": str, "fields": list[str | dict]}, ... ],
        "raw": str | None,           # cached encode; None once dirtied
        "seps": (field, component, repetition, subcomponent, escape),
    }

A *field entry* is the **raw repetition text** (``str``) until first componentized access; on the
first component/subcomponent read it is split on the message's own separators and the breakdown
cached in the entry as a ``dict`` (``{"text": str, "reps": list[list[list[str]]]}``). Component-less
fields stay bare strings — the same "rep is ``str`` vs structured" branch python-hl7 makes.

**MSH is parsed eagerly** (its MSH-1/MSH-2 give the separators every other split needs); **all other
segments are stored as raw text and split lazily on first field-path touch, then cached.** ``encode``
rebuilds the ``\\r``-delimited raw by joining on the actual separators **only when dirty**, else
returns the cached raw.

The semantics here mirror two *distinct* python-hl7 surfaces the existing code relies on:

* :func:`extract_field` — python-hl7's ``Segment.extract_field`` (what ``Peek`` uses). When the parse
  tree is **deeper** than the requested path it follows the first child to a leaf; a component read of
  a field with no component separator returns the **whole** value (the ``ORC-2.1`` of ``PLACER123`` →
  ``PLACER123`` rule), and the out-of-range **asymmetry** holds (valid over-index → ``""``;
  invalid-depth → ``IndexError``).
* :func:`extract_part` — the string-level component/subcomponent split ``Message`` uses (split only to
  the requested depth, never following first-children past it). These two **diverge** on a
  subcomponent-only field (``a&b`` at ``-1.1``: ``extract_field`` → ``a``; ``extract_part`` → ``a&b``),
  and both are preserved exactly.
"""

from __future__ import annotations

import copy
import operator
import re
import sys
from collections.abc import Callable, Iterator
from functools import lru_cache
from typing import TypedDict

from messagefoundry.controlchars import has_control_char

__all__ = [
    "ParsedMessage",
    "FieldEntry",
    "HL7ParseError",
    "DelimiterRewriteRefused",
    "CollidingDelimitersRefused",
    "parse",
    "clone",
    "extract_field",
    "field_values",
    "escape_outside_headers",
    "extract_part",
    "raw_field",
    "set_field",
    "encode",
    "encode_raw_separators",
    "encode_with_separators",
    "segment_ids",
    "separators",
    "HEADER_IDS",
    "is_delimiter_field",
    "unescape",
    "unescape_separators",
    "escape_leaf",
    "escape_leaf_alters",
    "escape_expansion_estimate",
    "EscapeScanLimitExceeded",
    "MAX_COUNTED_ESCAPE_OPENERS",
    "message_escape_char",
    "raise_if_blank_segment_scan",
    "addressable_segment_ids",
    "count_segments",
    "segment_index",
]


class HL7ParseError(ValueError):
    """The text is not readable HL7 v2: it does not begin with an ``MSH``, ``FHS`` or ``BHS``
    segment, or a header is too short to hold its encoding characters.

    Raised by :func:`parse`. Its text is fixed and quotes nothing from the body, because callers
    pass it on to a sender or a log and the body can carry PHI.
    """


class DelimiterRewriteRefused(ValueError):
    """:func:`encode_with_separators` met a value the target delimiters cannot carry as data (ADR
    0206 rule 4). Its text is fixed and quotes nothing from the message."""


class CollidingDelimitersRefused(ValueError):
    """A message's first line names too few encoding characters, and a default filled in for one
    is already another of its delimiters (:func:`filled_default_collides`, BACKLOG #5972), so a
    write to it, or an OBX-5 document read from it, could not be what the sender wrote. Raised by
    ``Message``'s writes, by a batch header written in such a head's delimiters, and by
    ``extract_obx_document`` on an OBX that holds an ED document. Deliberately not a
    ``BinaryCarriageError``: a Handler that skips an OBX on that error does not skip, and
    silently drop, such a document. Its text is fixed and quotes nothing from the message."""


class FieldEntry(TypedDict):
    """A componentized field entry (the cached breakdown of a field's raw text).

    ``text`` is the field's full raw text (every repetition); ``reps`` is the lazily-built
    ``repetition → component → subcomponent`` split of it on the message's own separators. A field
    is stored as a bare ``str`` until first component/subcomponent access, at which point this dict
    replaces it in ``fields`` and caches the split.
    """

    text: str
    reps: list[list[list[str]]]


class Segment(TypedDict):
    """One parsed segment: its id (``""`` for an empty/blank line) and its field entries.

    For a non-MSH segment, ``fields`` is populated **lazily** — it starts empty while the raw segment
    line waits in :data:`ParsedMessage`'s ``_lazy`` map, and is split into bare-``str`` field entries on
    first field touch (see :func:`_ensure_split`). MSH is split eagerly and never lazy.
    """

    id: str
    fields: list[str | FieldEntry]


class ParsedMessage(TypedDict):
    """The whole parsed message — see the module docstring for the shape. Build it with ``_lazy``
    as the first key, as :func:`parse` does, and copy it with :func:`clone`, never a walk of the
    dict (:func:`_ensure_split` says why)."""

    # Per-segment raw text awaiting a lazy split (index in ``segments`` → raw line). MSH is never
    # here (parsed eagerly). A segment leaves this map the first time a field path touches it.
    _lazy: dict[int, str]
    segments: list[Segment]
    raw: str | None
    seps: tuple[str, str, str, str, str]


# ---------------------------------------------------------------------------
# Parse
# ---------------------------------------------------------------------------


#: The header segments whose fields 1 and 2 hold the delimiters themselves (MSH-1/MSH-2,
#: BHS-1/BHS-2, FHS-1/FHS-2), numbered by the hidden offset :func:`_parse_msh` describes.
HEADER_IDS = ("MSH", "BHS", "FHS")

#: How much of a header line :func:`_extract_separators` reads: the id, MSH-1 and four encoding
#: characters. :func:`_first_line_head` cuts the pre-parse read to the same width.
_SEPARATOR_HEAD = 8


def _extract_separators(msh_line: str) -> tuple[str, str, str, str, str]:
    """Read ``(field, component, repetition, subcomponent, escape)`` from an MSH/BHS/FHS line.

    Replicates ``hl7.create_parse_plan``: ``sep0 = line[3]``; the encoding chars run from there to
    the next ``sep0``. A header with no separator after MSH-2 (``MSH|^~\\&`` and nothing more, legal
    since trailing empty fields may be omitted) reads MSH-2 to the end of the line. python-hl7's
    ``find`` returned ``-1`` there and sliced the last character off; that quirk is gone (BACKLOG
    #2589), and no case in the parity oracle has that shape. Defaults fill any missing slot:
    repetition ``~``, component ``^``, subcomponent ``&``, escape ``\\``.

    Only the field separator and the first four encoding characters are used, so the scan and the
    slice stop at :data:`_SEPARATOR_HEAD`: a long first line with no later separator costs nothing
    extra here.
    """
    sep0 = msh_line[3]
    end = msh_line.find(sep0, 4, _SEPARATOR_HEAD)
    seps = msh_line[3 : end if end != -1 else _SEPARATOR_HEAD]
    field = seps[0]
    component = seps[1] if len(seps) > 1 else "^"
    repetition = seps[2] if len(seps) > 2 else "~"
    escape = seps[3] if len(seps) > 3 else "\\"
    subcomponent = seps[4] if len(seps) > 4 else "&"
    return field, component, repetition, subcomponent, escape


def _parse_msh(msh_line: str, seps: tuple[str, str, str, str, str]) -> Segment:
    """Eagerly split the MSH/BHS/FHS line into field entries, hiding the separator offset.

    Mirrors ``hl7._split``'s special-casing: field 0 = the segment id, field 1 = the field separator
    char (MSH-1, returned raw), field 2 = the encoding-characters string (MSH-2, returned raw), and
    the *rest* come from splitting the remainder on the field separator. So ``fields[1]`` is MSH-1,
    ``fields[2]`` is MSH-2, ``fields[3]`` is the first real field (MSH-3). That numbering is the
    standard's for all three: HL7 v2 defines BHS-1 and FHS-1 as the batch and file field separator and
    BHS-2 and FHS-2 as their encoding characters, as MSH-1 and MSH-2 are (hl7apy's 2.3 and 2.5
    tables name them so), and the anonymizers' rules and leak check number them the same (BACKLOG
    #2998).

    A line with no separator after its encoding characters (``BHS|^~\\&``) keeps exactly those three
    entries, and one that ends in that separator (``BHS|^~\\&|``) gets an empty fourth, so
    :func:`_encode_segment` writes each back as it came (BACKLOG #2589, #2998).
    """
    field_sep = seps[0]
    sep0 = msh_line[3]
    sep_end = msh_line.find(sep0, 4)
    if sep_end == -1:
        return {"id": msh_line[:3], "fields": [msh_line[:3], sep0, msh_line[4:]]}
    fields: list[str | FieldEntry] = [msh_line[:3], sep0, msh_line[4:sep_end]]
    fields.extend(msh_line[sep_end + 1 :].split(field_sep))
    return {"id": msh_line[:3], "fields": fields}


_SHORT_HEADER = "message header is too short to read its encoding characters"


def header_line_head(segment: Segment) -> str:
    """A parsed MSH, BHS or FHS segment's id, field separator and encoding characters, closed by
    the field separator: the head of the line :func:`_extract_separators` and
    :func:`filled_default_collides` read, rebuilt from the parsed fields 1 and 2 rather than
    sliced from raw text."""
    fields = segment["fields"]
    field_sep = _field_text(fields[1])
    encoding = _field_text(fields[2]) if len(fields) > 2 else ""
    return segment["id"] + field_sep + encoding + field_sep


def filled_default_collides(line: str) -> bool:
    """Whether ``line`` names fewer than four encoding characters and the five separators
    :func:`_extract_separators` reads from it, its defaults filling the rest, are not five distinct
    characters. A default may be one already declared, as in ``MSH^^...`` (``^`` is the field
    separator and the default component one) or ``MSH|~|...`` (``~`` the declared component
    separator and the default repetition one), or the short header may repeat one itself, as
    ``MSH|^~~|...`` does. Every line is split on the first line's separators, so two structures
    would share one character and a write joining one would read back as the other (BACKLOG
    #5972). The parse accepts such a header, as ``Peek`` reads it, so a read sees what the sender
    sent; ``Message``'s writes refuse it, as every write to a short header was refused before.
    A header that declares all four is not judged here: it filled nothing, and what it repeats
    is its own (strict validation refuses that)."""
    end = line.find(line[3], 4, _SEPARATOR_HEAD)
    if len(line[4 : end if end != -1 else _SEPARATOR_HEAD]) >= 4:
        return False
    return len(set(_extract_separators(line))) < 5


def parse(norm: str) -> ParsedMessage:
    """Parse a ``\\r``-normalized HL7 string into a :class:`ParsedMessage`.

    ``norm`` is expected already normalized (line endings collapsed to ``\\r``); this mirrors
    ``hl7.parse`` by stripping surrounding whitespace, then splitting segments on ``\\r``. MSH is
    parsed eagerly (its separators are needed for everything else); other segments are stored raw and
    split lazily.

    Like ``hl7.create_parse_plan`` it enforces an **MSH/FHS/BHS leading segment**, raising
    :class:`HL7ParseError` when the first segment is anything else — so a non-HL7 body fed straight to
    :meth:`Message.parse` (which, unlike ``Peek.parse``, has no pre-parse no-MSH guard) is rejected
    instead of silently parsed with garbage separators read from arbitrary leading text.
    """
    strmsg = norm.strip()
    lines = strmsg.split("\r")
    if lines[0][:3] not in HEADER_IDS:
        raise HL7ParseError("message does not start with an MSH segment or an FHS/BHS batch header")
    # A header too short to hold MSH-1 and one encoding character ("MSH", "MSH|") cannot be read at
    # all. That is bad input, not a parser fault, so it is the same contract error (BACKLOG #1601).
    if len(lines[0]) < 5:
        raise HL7ParseError(_SHORT_HEADER)
    seps = _extract_separators(lines[0])

    field_sep = seps[0]
    segments: list[Segment] = []
    lazy: dict[int, str] = {}
    for index, line in enumerate(lines):
        if index == 0:
            # The first segment is MSH/BHS/FHS; split it eagerly off its own separators.
            segments.append(_parse_msh(line, seps))
            continue
        if line[:3] in HEADER_IDS:
            # A further header-style line (e.g. a stray MSH) also splits eagerly.
            if len(line) < 4:
                raise HL7ParseError(_SHORT_HEADER)
            segments.append(_parse_msh(line, seps))
            continue
        # The segment id is the token before the first field separator — python-hl7 derives it the
        # same way (``segment[0]`` after splitting the line on the field sep), so a non-3-char id
        # (e.g. ``PV``/``PIDX``/``NTEXY``/``Z``, a malformed feed) is filed under its real id instead of
        # the wrong ``line[:3]`` slice (which truncates/over-runs and can mis-collide with a real id).
        # An empty line (a blank segment from a ``\r\r``) has id ""; everything else defers its split.
        segments.append({"id": line.split(field_sep, 1)[0] if line else "", "fields": []})
        lazy[index] = line

    # ``_lazy`` goes in first so a reader walking the dict in insertion order meets it before
    # ``segments``, the order _ensure_split needs; clone() takes that order explicitly.
    return {"_lazy": lazy, "segments": segments, "raw": strmsg + "\r", "seps": seps}


def _ensure_split(msg: ParsedMessage, seg_index: int) -> None:
    """Split a lazily-stored segment's raw line into bare field strings (idempotent).

    A non-MSH segment is split on the field separator the first time a field path touches it; the
    field entries start as bare ``str`` (component split is deferred again, per field, to first
    componentized access). MSH segments are never lazy.

    The fields are stored **before** the raw line leaves ``_lazy``. A :meth:`Message.copy` clone
    shares this tree until one side writes, so another thread can read the segment mid-split. That
    can happen on a GIL build too, not only a free-threaded one: the GIL can switch threads between
    storing the fields and the ``pop``. A reader that looks at ``_lazy`` before ``fields`` then sees
    either the raw line or the full field list, never an empty segment (BACKLOG #5801). That holds
    for at least the readers in this module and :func:`clone`; a new reader must keep the same
    order. The ``pop`` changes the size of ``_lazy``, so nothing may iterate a shared ``_lazy`` in
    Python code: :func:`clone` copies it in one ``dict.copy`` call instead. The ``pop`` keeps its
    default because a racing split of the same segment may have removed it.
    """
    lazy = msg["_lazy"]
    raw = lazy.get(seg_index)
    if raw is None:
        return
    field_sep = msg["seps"][0]
    parts = raw.split(field_sep)
    # parts[0] is the segment id; fields are 1-based after it (matching python-hl7's Segment indexing
    # where index 0 is the id and field N is at list index N).
    msg["segments"][seg_index]["fields"] = list(parts)
    lazy.pop(seg_index, None)


def clone(msg: ParsedMessage) -> ParsedMessage:
    """A private deep copy of ``msg``, safe while another thread lazily splits the same tree.

    The copy-on-write copy behind :meth:`Message._ensure_owned`. ``_lazy`` is copied first and in
    one ``dict.copy`` call, which runs no Python code, so a concurrent :func:`_ensure_split` lands
    wholly before or after it and its ``pop`` cannot change the dict's size mid-iteration, the
    ``RuntimeError`` a ``copy.deepcopy`` of the tree could raise (BACKLOG #5801). ``segments`` is
    deep-copied after it, so a split landing in between leaves the copy holding the raw line, the
    fields, or both, never neither. The raw lines are ``str`` and shared, as ``copy.deepcopy``
    shares them.
    """
    return {
        "_lazy": msg["_lazy"].copy(),  # first: a dict display evaluates in order
        "segments": copy.deepcopy(msg["segments"]),
        "raw": msg["raw"],
        "seps": msg["seps"],
    }


def segment_index(msg: ParsedMessage, seg_id: str, occurrence: int) -> int | None:
    """List index of the ``occurrence``-th (1-based) segment with ``seg_id``, or None if absent.

    The occurrence scan at least these by-id paths resolve through: ``Message`` reads, its presence
    check, :func:`set_field`, and the ``Peek`` path (:func:`extract_field`); :func:`count_segments`
    and :func:`addressable_segment_ids` apply the same skip. Code that numbers occurrences from
    encoded lines or :func:`segment_ids` does not, unless it calls this. It uses python-hl7's
    ``segments()`` matcher, ``seg[0][0] == id``, which **skips a fieldless bare segment** (see
    :func:`_is_fieldless`), so a bare ``PID`` directly before a populated ``PID`` leaves the
    populated one occurrence 1, and a lone bare ``PID`` reads, counts and writes as an absent
    segment. This is the one statement of that rule; BACKLOG #5917 and ADR 0054 hold its history.
    This scan never raises; the blank segment blow-up python-hl7's matcher also has lives in
    :func:`raise_if_blank_segment_scan`, which the raising paths call first.
    """
    seen = 0
    for i, seg in enumerate(msg["segments"]):
        if seg["id"] == seg_id and not _is_fieldless(msg, i):
            seen += 1
            if seen == occurrence:
                return i
    return None


def _is_fieldless(msg: ParsedMessage, seg_index: int) -> bool:
    """Whether a segment line carries **no field separator at all** (just a bare id like ``PID``).

    This is the distinction python-hl7's ``segments()`` matcher turns on (see
    :func:`segment_index`): a fieldless line parses such that ``segment[0]`` is a plain ``str``
    (the id) rather than a ``Field``, so ``segment[0][0]`` is the id's first *character* — which never
    equals the id, so the segment is silently skipped by an id lookup. A line with even an empty
    trailing field (``PID|``) is *not* fieldless. Detected from the lazy raw line (no field sep) or,
    once split, a single field entry (only the id). MSH/BHS/FHS are always populated.
    """
    lazy_raw = msg["_lazy"].get(seg_index)
    if lazy_raw is not None:
        return msg["seps"][0] not in lazy_raw
    return len(msg["segments"][seg_index]["fields"]) <= 1


def raise_if_blank_segment_scan(msg: ParsedMessage) -> None:
    """Replicate python-hl7's ``Message.segments()`` blow-up on a blank/empty segment.

    python-hl7 resolves a segment by id with ``Sequence(seg for seg in self if seg[0][0] == id)``,
    which materializes ``seg[0][0]`` for **every** segment in the message — so an empty/blank segment
    (its first field is ``""``) makes ``""[0]`` raise ``IndexError('string index out of range')``,
    aborting the lookup **regardless of where the blank segment sits relative to the target**. Every
    by-id resolution that routes through that scan (``segment()``, ``extract_field``, whole-field
    assignment via ``msg["SEG.Fn"] = …``) therefore raises whenever the message carries any blank
    segment. python-hl7's tolerant ``str(segment[0])`` iteration (its legacy ``Message`` reads,
    presence and occurrence>1 writes) does **not** — so this guard is invoked only on the raising
    paths (:func:`extract_field`, and :func:`set_field` at occurrence 1) to keep that asymmetry. It is
    independent of the fieldless-segment skip, which every by-id path shares (:func:`segment_index`,
    BACKLOG #5917): a blank line raises here, a bare id never does.

    **Only a truly empty line raises** (BACKLOG #1594). A line that merely *starts* with the field
    separator (``|foo``) also has id ``""`` here, but python-hl7 parses it into a segment whose
    ``seg[0][0]`` is readable, so its scan does not raise. Keying on the id alone made the built-ins
    raise where python-hl7 did not. The empty line is recognised from its lazy raw (``""``) or, once
    split, from its single empty field entry.
    """
    for index, seg in enumerate(msg["segments"]):
        if seg["id"] == "" and _is_blank_line(msg, index):
            raise IndexError("string index out of range")


def _is_blank_line(msg: ParsedMessage, seg_index: int) -> bool:
    """Whether segment ``seg_index`` came from an empty line (a ``\\r\\r`` run), not ``|foo``."""
    lazy_raw = msg["_lazy"].get(seg_index)
    if lazy_raw is not None:
        return lazy_raw == ""
    return msg["segments"][seg_index]["fields"] in ([], [""])


def _field_text(entry: str | FieldEntry) -> str:
    """The raw text of a field entry, whether it is still a bare ``str`` or a cached dict."""
    return entry if isinstance(entry, str) else entry["text"]


def _componentize(
    msg: ParsedMessage, seg_index: int, fld: int, seps: tuple[str, str, str, str, str]
) -> FieldEntry:
    """Materialize (and cache in place) the ``repetition → component → subcomponent`` breakdown of a
    field, replacing its bare-``str`` entry with a :class:`FieldEntry` dict on first componentized
    access (the ADR data model's lazy field split).

    The caller has already ensured the segment is split and ``fld`` is in range. The cached ``reps``
    are a structural mirror of the raw ``text``; ``text`` stays authoritative (writes update it and
    drop the cache by re-assigning a bare ``str``), so the cache is only ever a read accelerator.
    """
    fields = msg["segments"][seg_index]["fields"]
    entry = fields[fld]
    if isinstance(entry, dict):
        return entry
    cached: FieldEntry = {"text": entry, "reps": _split_reps(entry, seps)}
    fields[fld] = cached
    return cached


# ---------------------------------------------------------------------------
# Reads
# ---------------------------------------------------------------------------


def raw_field(msg: ParsedMessage, seg_id: str, fld: int, occurrence: int = 1) -> str:
    """Raw text of ``seg_id``-``fld`` (1-based field) for the ``occurrence``-th segment.

    ``""`` if the segment occurrence or field is absent. For MSH this returns MSH-1/MSH-2 raw (the
    encoding chars), matching the hidden-offset model. This is the whole-field structural text — with
    any repetition delimiters — and is **not** unescaped (it is the inverse input to ``encode``).
    """
    seg_index = segment_index(msg, seg_id, occurrence)
    if seg_index is None:
        return ""
    _ensure_split(msg, seg_index)
    fields = msg["segments"][seg_index]["fields"]
    if fld < len(fields):
        return _field_text(fields[fld])
    return ""


def _split_reps(text: str, seps: tuple[str, str, str, str, str]) -> list[list[list[str]]]:
    """Split a field's raw text into ``repetition → component → subcomponent`` lists."""
    _field, comp_sep, rep_sep, sub_sep, _esc = seps
    return [[comp.split(sub_sep) for comp in rep.split(comp_sep)] for rep in text.split(rep_sep)]


def extract_field(
    msg: ParsedMessage,
    seg_id: str,
    fld: int,
    comp: int | None,
    sub: int | None,
    *,
    occurrence: int = 1,
    repetition: int = 1,
) -> str | None:
    """Resolve a field path the way python-hl7's ``Segment.extract_field`` does (the ``Peek`` path).

    Returns the value at ``(seg, fld, repetition, comp, sub)`` — first occurrence/first repetition by
    default. ``comp is None`` → whole-field structural text (with repetition delimiters), ``""`` → None.
    A component/subcomponent read returns the **unescaped** leaf, with these python-hl7 rules preserved
    exactly:

    * **whole-value-no-component:** a field with no component separator returns the whole value
      (``ORC-2.1`` of ``PLACER123`` → ``PLACER123``), because the tree terminates at a leaf before the
      requested depth and python-hl7 returns that leaf when the remaining path is all-1s.
    * **first-child descent:** when the tree is deeper than the path, follow the first child to a leaf.
    * **out-of-range asymmetry:** a valid-structure over-index returns ``""`` (→ None); an
      invalid-depth index (a component/sub past a leaf) raises ``IndexError``.

    Raises ``IndexError`` for the invalid-depth case (surfaced as None at the Peek layer); returns None
    for absent/empty. Also raises ``IndexError`` when the message carries a blank segment — python-hl7's
    ``extract_field`` resolves the segment through the raising ``segments()`` scan
    (:func:`raise_if_blank_segment_scan`), so byte-parity requires the same blow-up here. The Peek and
    Message layers never hand this function a blank segment: both drop empty lines before parsing
    (BACKLOG #1594), so the scan here is parity with the library, not a path the engine reaches.
    """
    raise_if_blank_segment_scan(msg)
    # python-hl7's ``extract_field`` resolves the segment through ``segments()``, which skips a
    # fieldless bare segment, as :func:`segment_index` does. A zero-match segments() raises KeyError
    # in python-hl7, mapped to None at the Peek layer; returning None here is the same result.
    seg_index = segment_index(msg, seg_id, occurrence)
    if seg_index is None:
        return None
    _ensure_split(msg, seg_index)
    fields = msg["segments"][seg_index]["fields"]

    if comp is None:
        if fld < len(fields):
            return _field_text(fields[fld]) or None
        return None

    comp_num = comp or 1
    sub_num = sub if sub is not None else 1

    # MSH-1 / MSH-2 (and the BHS/FHS analogues) are constructed as single-element leaf fields and
    # never split — python-hl7 returns their value **raw** (un-unescaped) for a comp=1/sub=1 read, and
    # raises ``IndexError`` for any deeper index (the path runs past the leaf). Handle before the split
    # logic so MSH-2's ``^~\&`` is not mistaken for component structure.
    if is_delimiter_field(seg_id, fld):  # noqa: SIM102
        if fld < len(fields):
            if comp_num == 1 and sub_num == 1:
                return _field_text(fields[fld]) or None
            raise IndexError(
                f"Field reaches leaf node before completing path: {seg_id}.{fld}.{comp_num}"
            )

    # Field absent: python-hl7 returns "" only when the whole remaining path is position 1.
    if fld >= len(fields):
        if repetition == 1 and comp_num == 1 and sub_num == 1:
            return None  # "" -> None
        raise IndexError(f"Field not present: {seg_id}.{fld}")

    seps = msg["seps"]
    # First componentized touch materializes and caches the field's rep→comp→sub breakdown (ADR data
    # model). ``reps`` mirrors python-hl7's parse tree: a leaf at a level is a single-element list whose
    # one child is itself a single-element list (no separator was present at that depth).
    reps = _componentize(msg, seg_index, fld, seps)["reps"]

    if repetition > len(reps):
        # A repeat beyond the present ones: python-hl7 only ever returns "" (→ None) when the rest of
        # the path is position 1; otherwise it is an out-of-tree access. Reads never pass an
        # out-of-range repetition in practice, so guard defensively.
        if comp_num == 1 and sub_num == 1:
            return None
        raise IndexError(f"Repetition not present: {seg_id}.{fld}")
    rep = reps[repetition - 1]

    # Leaf at the repetition level (python-hl7's ``rep`` is a bare string): no component AND no
    # subcomponent separator was present, i.e. exactly one component carrying one subcomponent.
    if len(rep) == 1 and len(rep[0]) == 1:
        if comp_num == 1 and sub_num == 1:
            return unescape(rep[0][0], seps) or None
        raise IndexError(
            f"Field reaches leaf node before completing path: {seg_id}.{fld}.{comp_num}"
        )

    if comp_num > len(rep):
        if sub_num == 1:
            return None  # "" -> None (valid over-index)
        raise IndexError(f"Component not present: {seg_id}.{fld}.{comp_num}")
    comp_subs = rep[comp_num - 1]

    # Leaf at the component level (python-hl7's ``component`` is a bare string): one subcomponent.
    if len(comp_subs) == 1:
        if sub_num == 1:
            return unescape(comp_subs[0], seps) or None
        raise IndexError(
            f"Field reaches leaf node before completing path: {seg_id}.{fld}.{comp_num}.{sub_num}"
        )

    if sub_num <= len(comp_subs):
        return unescape(comp_subs[sub_num - 1], seps) or None
    return None  # "" -> None (valid over-index)


def field_values(
    msg: ParsedMessage,
    seg_id: str,
    fld: int,
    comp: int | None,
    sub: int | None,
    *,
    limit: int | None = None,
) -> Iterator[str]:
    """Every non-empty value of a field path, across all segment occurrences and field repetitions,
    in message order (BACKLOG #5883). The first value is what a ``Peek.field`` read returns, if that
    read returns one.

    Each value comes from :func:`extract_field`, so its numbering, descent and unescaping apply. A
    whole-field read (``comp is None``) and a header's delimiter field yield once per occurrence: the
    first is already the structural text of every repetition, and the second is never split. A
    repetition the path runs past, or that ``extract_field`` raises on, yields nothing, as
    ``Peek.field`` reads such a value as absent, and the walk goes on.

    A later occurrence's whole-field text made only of the message's component, repetition and
    sub-component separators holds no value and yields nothing. The first occurrence yields what
    ``Peek.field`` reads, even when that text is only separators.

    Some shapes are not widened, because the parse could misread them, and read as ``Peek.field``
    does. A repetition character the governing header did not declare, or one shared with another
    separator, does not reliably mark a repetition, so only the first is read; later occurrences
    still are. The governing header is the nearest header at or above the occurrence, so a later
    header declaring only its component separator leaves the lines after it unsplit; there a later
    whole field holding a repetition character is not read as only separators. A split leaving an
    odd count of escape characters in any piece may have cut an escape sequence, so only the first
    is read there too. That also catches a stray escape:
    ``AAA~BBB~C:\\DIR`` holds three real repetitions and the walk reads only ``AAA``. The parse
    splits every line on the first header's separators, so the walk stops at a later header declaring
    others; when the first occurrence lies past such a header, only its first value is read. A
    malformed header-like line such as ``BHSZ|note`` counts as such a header. So a search can still
    under-report: a stray escape limits its field to the first repetition, and a header-like line
    ends the walk.

    ``extract_field`` finds an occurrence by scanning from the top, so calling it with each
    ``occurrence`` would be quadratic in segments. It is called here on a one-segment view instead,
    holding one repetition at a time, so the walk is linear in the message and keeps no component
    split of a field. An empty repetition is skipped unsplit. A blank line is not an occurrence and
    raises nothing here; a ``Peek``-parsed message holds none.

    ``limit``, when given, caps the repetitions read, an empty one included, and the walk stops
    there; at least one is always read, so the first value is still what ``Peek.field`` reads. A
    component read splits a field no further than the cap, and a field whose repetitions are not
    walked is cut at its first repetition character before ``extract_field`` reads it. When the
    unsplit rest holds an escape character the escape rule above cannot judge it, so that field
    reads only its first repetition. A whole-field read still hands ``extract_field`` the whole
    text. A ``limit`` below 1 raises ``ValueError`` here, before the walk starts.
    """
    if limit is not None and limit < 1:
        raise ValueError(f"limit must be at least 1, got {limit}")
    return _walk_field_values(msg, seg_id, fld, comp, sub, sys.maxsize if limit is None else limit)


def _walk_field_values(
    msg: ParsedMessage, seg_id: str, fld: int, comp: int | None, sub: int | None, remaining: int
) -> Iterator[str]:
    """The generator behind :func:`field_values`, which validated ``remaining`` (its limit)."""
    seps = msg["seps"]
    _field_sep, comp_sep, rep_sep, sub_sep, esc = seps
    rep_collides = rep_sep in (comp_sep, sub_sep, esc)
    delimiter = is_delimiter_field(seg_id, fld)
    unmarked_rep = True  # set from the first header, which segments[0] always is
    seen = crossed = False
    for index, seg in enumerate(msg["segments"]):
        if seg["id"] in HEADER_IDS:
            if index and _extract_separators(header_line_head(seg)) != seps:
                if seen:
                    return
                crossed = True
            else:
                # Each header governs the lines after it, so a later header that declares no
                # repetition character leaves its own lines unsplit, as the first header would.
                unmarked_rep = rep_collides or len(_field_text(seg["fields"][2])) < 2
        if seg["id"] != seg_id or _is_fieldless(msg, index):
            continue
        if remaining == 0:
            return
        later = seen
        seen = True
        _ensure_split(msg, index)
        fields = seg["fields"]
        if fld >= len(fields):
            if crossed:
                return
            continue
        text = _field_text(fields[fld])
        # Under a header that did not declare it, the repetition character is data, not structure.
        structural = comp_sep + sub_sep if unmarked_rep else comp_sep + rep_sep + sub_sep
        if later and comp is None and not delimiter and not text.strip(structural):
            continue
        parts = [text]
        if comp is not None and not delimiter:
            if unmarked_rep or crossed:
                # extract_field reads only the first repetition of what it is given, so cut there:
                # the value is the same and the rest of a huge field is never split.
                parts = [text.split(rep_sep, 1)[0]]
            else:
                # Split no further than the budget reads; a last piece past it is the unread rest.
                split = text.split(rep_sep, remaining)
                rest = split.pop() if len(split) > remaining else ""
                # The rest's own pieces are not counted, so an escape in it is judged as unknown.
                if esc in rest or any(part.count(esc) % 2 for part in split):
                    parts = [split[0]]
                else:
                    parts = split
        held: list[str | FieldEntry] = list(fields)
        view: ParsedMessage = {
            "_lazy": {},
            "segments": [{"id": seg_id, "fields": held}],
            "raw": None,
            "seps": seps,
        }
        for part in parts:  # never longer than ``remaining``, which is at least 1 here
            remaining -= 1
            if not part:
                continue
            held[fld] = part
            try:
                value = extract_field(view, seg_id, fld, comp, sub)
            except (IndexError, ValueError):
                continue
            if value is not None:
                yield value
        if crossed:
            return


def escape_outside_headers(msg: ParsedMessage) -> bool:
    """Whether the message's escape character occurs anywhere but in a header's own encoding
    characters (MSH-2, BHS-2, FHS-2), where a header that declares it always holds it. Where it does
    not, no read unescapes anything, so every value read is a slice of ``msg["raw"]``."""
    raw = msg["raw"]
    esc = msg["seps"][4]
    if raw is None:
        return True
    declared = sum(
        _field_text(seg["fields"][2]).count(esc)
        for seg in msg["segments"]
        if seg["id"] in HEADER_IDS and len(seg["fields"]) > 2
    )
    return raw.count(esc) > declared


def extract_part(
    rep_text: str,
    comp: int,
    sub: int | None,
    seps: tuple[str, str, str, str, str],
) -> str | None:
    """Component/subcomponent within a single repetition's text — the ``Message`` string-level split.

    This is the semantics ``Message._extract`` uses: split ``rep_text`` only to the requested depth
    (never descend into first-children past it), unescape the leaf, and return None for an
    absent/empty part. It **diverges** from :func:`extract_field` on a subcomponent-only field: for
    ``rep_text='a&b'``, ``extract_part(comp=1, sub=None)`` returns ``'a&b'`` (whole component), whereas
    ``extract_field`` returns ``'a'`` (first subcomponent). Both are preserved by design.
    """
    _field, comp_sep, _rep_sep, sub_sep, _esc = seps
    comps = rep_text.split(comp_sep)
    if comp > len(comps):
        return None
    value = comps[comp - 1]
    if sub is None:
        return unescape(value, seps) or None
    subs = value.split(sub_sep)
    return (unescape(subs[sub - 1], seps) or None) if sub <= len(subs) else None


def segment_ids(msg: ParsedMessage) -> list[str]:
    """Ordered segment ids (``["MSH", "EVN", "PID", ...]``); an empty/blank segment is ``""``.

    Positional: one entry per line, a fieldless bare segment included, so an index here is an index
    for :func:`add_segment_line` and :func:`delete_segment_at`. To count or number occurrences, use
    :func:`addressable_segment_ids`, which agrees with :func:`segment_index`.
    """
    return [seg["id"] for seg in msg["segments"]]


def addressable_segment_ids(msg: ParsedMessage) -> list[str | None]:
    """:func:`segment_ids` with each fieldless bare segment replaced by ``None``.

    The same length and positions as :func:`segment_ids`, but an entry matches an id only where
    :func:`segment_index` counts that line as an occurrence, so a count or an occurrence translation
    built on it agrees with every by-id read and write (BACKLOG #5917).
    """
    return [None if _is_fieldless(msg, i) else seg["id"] for i, seg in enumerate(msg["segments"])]


def count_segments(msg: ParsedMessage, seg_id: str) -> int:
    """How many ``seg_id`` segments :func:`segment_index` can reach, so a fieldless bare line is not
    counted. Tests fieldlessness only on lines whose id matches, so no list is built."""
    return sum(
        1
        for i, seg in enumerate(msg["segments"])
        if seg["id"] == seg_id and not _is_fieldless(msg, i)
    )


def is_delimiter_field(seg_id: str, fld: int) -> bool:
    """Whether ``seg_id``-``fld`` is a header's field separator or encoding characters."""
    return seg_id in HEADER_IDS and fld in (1, 2)


def separators(msg: ParsedMessage) -> tuple[str, str, str, str, str]:
    """The message's ``(field, component, repetition, subcomponent, escape)`` separators."""
    return msg["seps"]


# ---------------------------------------------------------------------------
# Escape / unescape — byte-parity with hl7.util
# ---------------------------------------------------------------------------

# Upper bound on an HL7 rich-text repetition escape (e.g. ``\.in5\`` = indent 5). Real messages use
# tiny counts; without a cap, a ~15-byte ``\.in2000000000\`` expands to gigabytes synchronously on the
# event loop *before* the ACK — an unauthenticated memory-exhaustion DoS (DELTA-01). An over-limit or
# non-numeric count is treated as an unmappable sequence and dropped, matching python-hl7's own
# log-and-discard for sequences it cannot map. This is a deliberate divergence from python-hl7's
# UNBOUNDED expansion: the built-in is the default hot-path backend (ADR 0054), so it must be the one
# to bound the allocation (the upstream raw-size cap cannot — a tiny input expands past it).
MAX_ESCAPE_REPEAT = 512

#: The **counted** rich-text escapes — the ``\.xx[N]\`` family — mapped to the text ONE repeat emits.
#: Hoisted out of :func:`unescape` (which splices it into its ``default_map``) so the pre-parse
#: estimator's width table can be *derived* from it (:data:`_REPEAT_WIDTHS`) instead of copied: adding
#: a counted escape here necessarily extends the estimator, so the aggregate budget (ASVS 1.3.3)
#: cannot silently stop measuring a branch that expands. ``tests/test_builtin_hl7_hardening.py``
#: additionally asserts, by AST, that ``unescape`` declares no dotted key of its own.
_RICH_TEXT_MAP: dict[str, str] = {
    ".br": "\r",
    ".sp": "\r",
    ".fi": "",
    ".nf": "",
    ".in": "    ",
    ".ti": "    ",
    ".sk": " ",
    ".ce": "\r",
}


def unescape(field: str, seps: tuple[str, str, str, str, str]) -> str:
    """Unescape an HL7 leaf value — byte-parity with ``hl7.util.unescape``.

    Converts ``\\F\\ \\S\\ \\R\\ \\T\\ \\E\\`` back to the message's own delimiters (read from
    ``seps``, never hardcoded), expands ``\\Xhh..\\`` hex runs, applies the rich-text/highlight map,
    and **drops** sequences it cannot map (matching python-hl7, which logs and discards them). A value
    with no escape character is returned unchanged. MSH-1/MSH-2 are never passed here (the caller
    returns them raw).

    **One deliberate divergence from python-hl7 0.4.5.** An escape character that no second escape
    character closes (``SMITH\\``, ``JO\\E``) is kept, with the text after it, as data. python-hl7
    dropped it, so ``SMITH\\`` read as ``SMITH``: upstream python-hl7 issue 84. Nothing in the value
    says it was a sequence, so dropping it loses bytes the sender sent. :func:`unescape_separators`
    already keeps an unterminated run the same way. Nothing is expanded, so the ASVS 1.3.3 budget is
    unaffected.
    """
    field_sep, comp_sep, rep_sep, sub_sep, esc = seps
    if not field or esc not in field:
        return field

    # The dotted (counted) entries come from _RICH_TEXT_MAP, never from a literal here: the
    # pre-parse expansion estimator derives its width table from that constant, and a dotted key
    # declared inline would expand at parse time while contributing nothing to the budget.
    default_map = {
        "H": "_",
        "N": "_",
        "F": field_sep,
        "S": comp_sep,
        "R": rep_sep,
        "T": sub_sep,
        "E": esc,
        **_RICH_TEXT_MAP,
    }

    out: list[str] = []
    collecting: list[str] = []
    in_seq = False
    for c in field:
        if in_seq:
            if c == esc:
                in_seq = False
                value = "".join(collecting)
                collecting = []
                if not value:
                    continue
                if value in default_map:
                    out.append(default_map[value])
                elif value.startswith(".") and value[:3] in default_map:
                    try:
                        count = int(value[3:])
                    except ValueError:
                        # Non-numeric repeat count (e.g. ``\.inX\``): unmappable — drop it, matching
                        # the hex branch below and python-hl7's log-and-discard. (DELTA-02: an
                        # uncaught ValueError here previously escaped the pre-ACK summarize() and
                        # dropped a parseable message with no disposition, breaking count-and-log.)
                        continue
                    if not 0 <= count <= MAX_ESCAPE_REPEAT:
                        # Reject absurd/negative counts BEFORE the multiply (DELTA-01 DoS clamp).
                        continue
                    out.append(default_map[value[:3]] * count)
                elif value[0] in ("C", "M"):
                    # Inline character-set switches: python-hl7 logs and emits nothing.
                    continue
                elif value[0] == "X":
                    hexval = value[1:]
                    try:
                        for off in range(0, len(hexval), 2):
                            out.append(chr(int(hexval[off : off + 2], 16)))
                    except ValueError:
                        # python-hl7 logs and drops a malformed hex run.
                        continue
                # Any other sequence is unmappable: python-hl7 logs and drops it.
            else:
                collecting.append(c)
        elif c == esc:
            in_seq = True
        else:
            out.append(c)
    if in_seq:  # unterminated trailing run: keep it as data (python-hl7 issue 84, see above)
        out.append(esc + "".join(collecting))
    return "".join(out)


# --- aggregate expansion budget (ASVS 1.3.3) --------------------------------
#
# MAX_ESCAPE_REPEAT clamps ONE escape; *composition* was unbounded, so a size-capped body could still
# expand ~256x while being unescaped leaf by leaf. The functions below let a caller measure that
# growth BEFORE parsing (see ``peek.enforce_expansion_budget``), so the breach is a pre-ACK contract
# error instead of a multi-GiB allocation on the event loop.

#: The rich-text escapes that take a repeat COUNT (``\.in5\`` = indent 5) mapped to the width of ONE
#: repeat. These are the only *expanding* branches of :func:`unescape`: every other branch contracts
#: (``\F\``/``\H\`` are >=3 chars in and 1 out; ``\Xhh..\`` is len(hex)+3 in and len(hex)//2 out) or
#: drops to ``""``. **Derived** from :data:`_RICH_TEXT_MAP` — the same object ``unescape`` splices into
#: its ``default_map`` — so a counted escape cannot be added to one and forgotten in the other. (A
#: hand-copied table could only be checked in one direction: iterating it detects a changed width but
#: never an ADDITION on the ``unescape`` side, which is precisely the silent hole.)
_REPEAT_WIDTHS: dict[str, int] = {prefix: len(text) for prefix, text in _RICH_TEXT_MAP.items()}

#: The subset the scanner actually looks for: only prefixes whose ONE repeat is non-empty. ``.fi``
#: and ``.nf`` map to ``""``, so ``count x 0`` is 0 for any count — they provably cannot contribute
#: to the estimate, and matching them only buys an attacker Python-level iterations for free (a
#: 16 MiB body of ``\.fia`` scanned at 3.3M iterations / ~1.6 s before this exclusion, and was then
#: ACCEPTED with an estimate of 0). Derived, never hand-listed, and
#: ``test_repeat_widths_track_unescape_output`` asserts every EXCLUDED prefix really is width 0, so a
#: future ``_RICH_TEXT_MAP`` edit that gave one of them a body cannot leave it silently unscanned.
_EXPANDING_PREFIXES: tuple[str, ...] = tuple(p for p, w in _REPEAT_WIDTHS.items() if w > 0)

#: Ceiling on the number of counted-escape openers :func:`escape_expansion_estimate` will walk before
#: refusing the body outright — a pre-parse resource cap in the same family as
#: ``peek.DEFAULT_MAX_SEGMENTS``, and the reason the estimator's cost is O(1) in the payload rather
#: than O(len(norm)).
#:
#: The running-total ``limit`` cannot bound this work on its own: an opener whose count is absent,
#: non-numeric or <= 0 adds *nothing* to the total, so the cheapest hostile bodies never trip the
#: short-circuit and buy a full multi-million-iteration walk on the pre-ACK event loop for free.
#: This ceiling is the bound that holds for EVERY payload shape. At ~0.24 us per opener the cap costs
#: ~25 ms of Python — the same order as the single C-speed scan the estimator already pays on a
#: 16 MiB body (~50 ms) — versus the 1-2 s stall an uncapped walk allowed.
#:
#: Sized to be unreachable by real traffic rather than tight: ``\.br\``/``\.in\`` (no count) are
#: skipped by the scanner's lookahead, so this counts only the ``\.inN\`` *counted* forms, and a
#: message that passes ``enforce_size_limits`` carries at most 10,000 segments — so tripping it takes
#: an average of 10 counted rich-text escapes in every segment of a maximal batch.
MAX_COUNTED_ESCAPE_OPENERS = 100_000


class EscapeScanLimitExceeded(ValueError):
    """The body carries more counted-escape openers than the estimator will walk.

    Raised by :func:`escape_expansion_estimate` and converted by
    :func:`~messagefoundry.parsing.peek.enforce_expansion_budget` into the ``HL7PeekError`` contract
    error the listener already dead-letters and NAKs — so an unscannable body is *refused and logged*,
    never accepted un-measured and never quietly walked at attacker-chosen cost.
    """


_ESCAPE_DEFAULT = "\\"

#: A run of whitespace as ``str.strip`` counts it, matched in place so nothing is copied.
_WS_RUN = re.compile(r"\s*")


def _whitespace_end(text: str, pos: int, endpos: int) -> int:
    """Where the whitespace run starting at ``pos`` ends, scanning no further than ``endpos``."""
    match = _WS_RUN.match(text, pos, endpos)
    return match.end() if match else pos  # ``\s*`` always matches; this satisfies the type


def _first_line_head(norm: str) -> str:
    """The first :data:`_SEPARATOR_HEAD` characters of the line :func:`parse` takes as its first,
    ``norm.strip().split("\\r")[0]``, without copying the body. This runs before the ACK on every
    message, where a ``strip`` would copy all of a body that ends in ``\\r``."""
    end = len(norm)
    start = _whitespace_end(norm, 0, end)
    cr = norm.find("\r", start)
    stop = end if cr == -1 else cr
    head = norm[start : min(stop, start + _SEPARATOR_HEAD)]
    # strip() trims the head only when everything after it is whitespace (``\r`` included), and
    # only a head ending in whitespace can change, so the scan runs for that case alone.
    if head[-1:].isspace() and _whitespace_end(norm, start + len(head), end) == end:
        head = head.rstrip()
    return head


def message_escape_char(norm: str) -> str:
    """Best-effort read of a raw message's OWN escape character (MSH-2's 4th encoding char).

    Takes the first line :func:`parse` takes (:func:`_first_line_head` finds in place what
    ``parse``'s own ``strip`` and split give, a match a test pins) and calls
    :func:`_extract_separators` itself, so the budget and the **built-in** parser can never disagree
    about which character escapes a given message — a disagreement would let a payload hide its
    escapes from the pre-parse budget. It differs only in being defensive: this runs *before* any
    parse, on bytes that may not be HL7 at all, so a short/malformed header falls back to HL7's
    default ``\\`` rather than indexing off the end. Never hardcodes the escape character for a
    well-formed message (CLAUDE.md §8).
    """
    line = _first_line_head(norm)
    if len(line) < 4:
        return _ESCAPE_DEFAULT
    return _extract_separators(line)[4]


@lru_cache(maxsize=8)
def _repeat_escape_scanner(esc: str) -> re.Pattern[str]:
    """Compiled finder for a *counted* rich-text escape opener (``\\.in`` …) for this escape char.

    Two narrowings, both of which can only ever remove openers that provably contribute zero, so
    neither can under-estimate:

    * only :data:`_EXPANDING_PREFIXES` — a zero-width repeat (``.fi``, ``.nf``) multiplies to 0;
    * a negative lookahead skipping the count-less ``\\.in\\`` form, which ``unescape`` drops.

    Both narrowings are about *cost*, not correctness: an ordinary ``\\.br\\``-heavy report therefore
    costs one C-speed scan and no Python-level work at all. That is a statement about benign traffic
    only — an attacker picks the shape, so the number of Python-level iterations is bounded by
    :data:`MAX_COUNTED_ESCAPE_OPENERS` rather than by anything the pattern does.
    """
    prefixes = "|".join(prefix[1:] for prefix in _EXPANDING_PREFIXES)
    e = re.escape(esc)
    return re.compile(rf"{e}\.({prefixes})(?!{e})")


def escape_expansion_estimate(
    norm: str,
    *,
    limit: int | None = None,
    max_openers: int | None = MAX_COUNTED_ESCAPE_OPENERS,
) -> int:
    """Worst-case characters HL7 escape expansion can ADD across ``norm``, WITHOUT parsing it.

    Only the counted rich-text escapes expand (:data:`_REPEAT_WIDTHS`); every other branch of
    :func:`unescape` contracts or drops. Summing ``count x width`` over every counted opener in the
    raw text therefore bounds the total growth of *all* the message's unescaped leaves — an opener is
    matched wherever it appears, so no leaf-level pairing can hide one (an escape run that a leaf
    boundary would break up is counted anyway, which over-estimates a malformed body but can never
    under-estimate a real one).

    The estimate deliberately ignores :data:`MAX_ESCAPE_REPEAT` and models the *unclamped* worst
    case, so it can only over-estimate; the clamp stays a second, in-unescape line of defence for
    counts that pass the budget.

    **Cost.** ``limit`` stops the scan once the running total breaches it — but the total alone can
    never bound the work, because the *cheapest* hostile openers are exactly the ones that add
    nothing to it: a count that is absent, non-numeric or ``<= 0`` contributes 0, so the
    short-circuit is unreachable for the bodies an attacker actually sends. ``max_openers`` is
    therefore the load-bearing bound: it caps the number of Python-level iterations independently of
    payload shape, and a body carrying more counted openers than that is refused
    (:class:`EscapeScanLimitExceeded`) rather than walked. Do not read the ``limit`` short-circuit as
    a general cost bound — it holds only for bodies that breach.

    Raises :class:`EscapeScanLimitExceeded` when ``max_openers`` is exceeded; ``None`` disables the
    cap and is for tests/analysis only — never for a body off the wire.
    """
    esc = message_escape_char(norm)
    total = 0
    # Counts EVERY iteration, including the ones that `continue` — an iteration is the unit of cost,
    # and the zero-contribution branches are precisely the cheap attack.
    openers = 0
    for match in _repeat_escape_scanner(esc).finditer(norm):
        openers += 1
        if max_openers is not None and openers > max_openers:
            raise EscapeScanLimitExceeded(
                f"message carries more than {max_openers} counted escape openers"
            )
        end = norm.find(esc, match.end())
        if end == -1:
            continue  # unterminated sequence: unescape collects and drops it
        try:
            # int() — never a `\d+` capture in the pattern. `unescape` reads the count with int(),
            # which accepts ' 5', '+5' and '5_0'; a digits-only capture would MISS those and
            # under-estimate, which is the one direction the budget must never fail in.
            count = int(norm[match.end() : end])
        except ValueError:
            # Non-numeric or absurdly long count — unescape drops it too (DELTA-02), so it adds
            # nothing on either backend.
            continue
        if count <= 0:
            continue
        total += count * _REPEAT_WIDTHS["." + match.group(1)]
        if limit is not None and total > limit:
            break
    return total


#: Code points a leaf write carries as a ``\\Xhh\\`` hex escape (ADR 0205 rule 2): the
#: :mod:`messagefoundry.controlchars` alphabet less TAB, CR and LF (a write refuses CR and LF first).
#: Scanned to U+00FF, the most ``\\Xhh\\`` can carry, so a widening of that alphabet reaches here too.
_HEX_ESCAPED_CONTROLS: tuple[str, ...] = tuple(
    chr(cp) for cp in range(0x100) if has_control_char(chr(cp)) and cp not in (0x09, 0x0A, 0x0D)
)


@lru_cache(maxsize=32)
def _leaf_escape_table(seps: tuple[str, str, str, str, str]) -> dict[int, str]:
    """The ``str.translate`` table :func:`escape_leaf` applies for one separator set."""
    field_sep, comp_sep, rep_sep, sub_sep, esc = seps
    table = {ord(ch): f"{esc}X{ord(ch):02X}{esc}" for ch in _HEX_ESCAPED_CONTROLS}
    # The delimiters go in after the controls, so a separator that is itself a control character
    # keeps its structural escape; the escape character goes in last for the same reason.
    for char, code in ((sub_sep, "T"), (rep_sep, "R"), (comp_sep, "S"), (field_sep, "F")):
        table[ord(char)] = f"{esc}{code}{esc}"
    table[ord(esc)] = f"{esc}E{esc}"
    return table


def escape_leaf(value: str, seps: tuple[str, str, str, str, str]) -> str:
    """Escape the structural delimiters, the escape char and the control characters in ``value``.

    ``Message._escape_leaf`` delegates here (NOT to python-hl7's ``escape``, which hex-encodes
    non-ASCII and corrupts CJK/accented names). The delimiters and the escape char become
    ``\\F\\ \\S\\ \\R\\ \\T\\ \\E\\``, and each C0 control and DEL except TAB, CR and LF becomes a
    ``\\Xhh\\`` hex escape (ADR 0205 rule 2). CR and LF pass through raw: a caller must refuse them
    first, as :meth:`Message.set` does. Everything else passes through.

    It is ONE ``str.translate`` pass, so nothing it inserts is scanned again. That matters when a
    separator is a letter or digit an escape is made of: MSH-2 ``F~\\&`` makes ``F`` the component
    separator, and a chained replace rewrote the ``F`` of a ``\\F\\`` it had just written. The output
    round-trips through :func:`unescape` whenever the escape char is not itself one of the letters
    or hex digits an escape holds. Separately, the parser splits a field on its separators before
    it unescapes anything, so when a separator is such a letter, an escape this function writes
    that holds it (``\\F\\`` under component separator ``F``) is split on re-parse. A hex escape of
    the character, or refusing the write, would avoid that; this function does neither yet."""
    return value.translate(_leaf_escape_table(seps))


@lru_cache(maxsize=32)
def _leaf_escaped_chars(seps: tuple[str, str, str, str, str]) -> tuple[str, ...]:
    """Every character :func:`escape_leaf` rewrites under ``seps``: the keys of its table. The
    delimiters come first, so a value holding one, the likelier refusal, is found on an early
    pass rather than after one full pass per control character."""
    keys = [chr(code) for code in _leaf_escape_table(seps)]
    return tuple(sorted(keys, key=lambda ch: ch not in seps))


def escape_leaf_alters(value: str, seps: tuple[str, str, str, str, str]) -> bool:
    """Whether :func:`escape_leaf` would change ``value`` under ``seps``, without building the copy.

    Exact by construction: :func:`escape_leaf` is one ``str.translate`` over a table that maps each
    of its keys to an escape at least three characters long and leaves every other character as it
    is, so the output differs from ``value`` exactly when ``value`` holds a key. One ``in`` scan per
    key, a few dozen of them, so the cost is linear in ``value`` and no copy of it is made. The
    translate itself is not: measured on hostile input it grew faster than the value (BACKLOG
    #5099), which matters where a sender's value is checked before the ACK."""
    return any(ch in value for ch in _leaf_escaped_chars(seps))


def unescape_separators(value: str, seps: tuple[str, str, str, str, str]) -> str:
    """Convert ONLY the four structural-delimiter escapes (``\\F\\ \\S\\ \\R\\ \\T\\``) to their RAW
    MSH-derived separator characters, passing everything else through **verbatim** (BACKLOG #107).

    This is the deliberate escape-hatch codec that emits reserved separators as raw bytes for a partner
    that cannot decode HL7 escapes — the inverse of :func:`escape_leaf` for the *structural* set only.
    Unlike :func:`unescape` it does **not** expand hex/rich-text runs or drop unmappable sequences: any
    non-structural escape (``\\E\\``, ``\\Xhh\\``, ``\\.br\\``, ``\\H\\`` …) is re-emitted unchanged, and
    a real (already-raw) separator inside ``value`` passes straight through — so the function is safe to
    run over a whole field/segment's raw text, not just a single leaf.

    It walks ``value`` with the escape-char **state machine** (never a blind ``str.replace``) so an
    escaped escape ``\\E\\`` is consumed as one protected unit: a literal-backslash datum written as
    ``\\E\\F\\E\\`` is preserved as ``\\E\\F\\E\\``, never mis-read as a ``\\F\\`` to raw-ize. Separators
    are read from ``seps`` (MSH-1/MSH-2), never hardcoded. An unterminated trailing escape is emitted
    verbatim rather than dropped, so no byte is lost.
    """
    field_sep, comp_sep, rep_sep, sub_sep, esc = seps
    if esc not in value:
        return value  # no escape character at all → nothing to convert, byte-identical
    structural = {"F": field_sep, "S": comp_sep, "R": rep_sep, "T": sub_sep}
    out: list[str] = []
    collecting: list[str] = []
    in_seq = False
    for c in value:
        if in_seq:
            if c == esc:
                in_seq = False
                seq = "".join(collecting)
                collecting = []
                if seq in structural:
                    out.append(structural[seq])  # \F\ \S\ \R\ \T\ → raw byte
                else:
                    out.append(f"{esc}{seq}{esc}")  # \E\, hex, rich-text: emit unchanged
            else:
                collecting.append(c)
        elif c == esc:
            in_seq = True
        else:
            out.append(c)
    if in_seq:  # unterminated escape run: re-emit the opener + remainder verbatim (never drop data)
        out.append(esc + "".join(collecting))
    return "".join(out)


# ---------------------------------------------------------------------------
# Writes
# ---------------------------------------------------------------------------


def set_field(
    msg: ParsedMessage, seg_id: str, fld: int, raw_value: str, occurrence: int = 1
) -> None:
    """Assign the whole raw field text at ``seg_id``-``fld`` for the ``occurrence``-th segment.

    The field list is extended with empty fields up to ``fld`` if needed (matching python-hl7's
    auto-extend on assignment). ``raw_value`` is the caller's already-built structural text
    (components/repetitions and any needed escaping done by the ``Message`` write path) and is stored
    verbatim as a bare ``str`` (re-componentized lazily on a later read). Marks the message dirty so
    the next :func:`encode` rebuilds the raw. Raises ``KeyError`` if the segment occurrence is absent.

    Every occurrence resolves through :func:`segment_index`, the scan the reads and the ``Message``
    presence check use, so a fieldless bare segment is skipped here too: a bare ``PID`` before a
    populated one leaves the write on the populated one, and a lone bare ``PID`` is a ``KeyError``
    (BACKLOG #5917). For ``occurrence == 1`` a blank segment anywhere still raises ``IndexError``
    (:func:`raise_if_blank_segment_scan`), byte-parity with python-hl7's whole-field assignment
    (``msg["SEG.Fn"] = …`` → the raising ``segments()`` scan); the ``Message`` layer drops empty lines
    before parsing, so only a tree-held blank segment reaches it.
    """
    if occurrence == 1:
        raise_if_blank_segment_scan(msg)
    seg_index = segment_index(msg, seg_id, occurrence)
    if seg_index is None:
        raise KeyError(f"cannot set absent segment {seg_id!r} occurrence {occurrence}")
    _ensure_split(msg, seg_index)
    fields = msg["segments"][seg_index]["fields"]
    while len(fields) <= fld:
        fields.append("")
    fields[fld] = raw_value
    msg["raw"] = None  # dirty: encode() must rebuild


def add_segment_line(
    msg: ParsedMessage, seg_id: str, fields: list[str], index: int | None = None
) -> None:
    """Insert a new segment built from ``fields`` (already field-split) at a 1-based ``index``.

    ``index`` is the position among segments (``1`` = just after MSH); ``None`` appends at the end.
    ``fields`` is the full list including the segment id at position 0 (so ``fields[0] == seg_id``).
    The segment is stored fully split (bare strings) so it never needs a lazy pass. Marks dirty.
    Raises ``ValueError`` on an out-of-range ``index``.
    """
    new_seg: Segment = {"id": seg_id, "fields": list(fields)}
    segments = msg["segments"]
    if index is None:
        segments.append(new_seg)
    else:
        if index < 1 or index > len(segments):
            raise ValueError(
                f"index {index} out of range (1..{len(segments)}); index 1 is after MSH"
            )
        segments.insert(index, new_seg)
        # Lazy keys are positional; an insert shifts every key at/after the insert point.
        if msg["_lazy"]:
            msg["_lazy"] = {(k + 1 if k >= index else k): v for k, v in msg["_lazy"].items()}
    msg["raw"] = None


def delete_segment_at(msg: ParsedMessage, index: int) -> None:
    """Delete the segment at list ``index`` (0-based), fixing up lazy keys. Marks dirty."""
    del msg["segments"][index]
    if msg["_lazy"]:
        msg["_lazy"] = {
            (k - 1 if k > index else k): v for k, v in msg["_lazy"].items() if k != index
        }
    msg["raw"] = None


# ---------------------------------------------------------------------------
# Encode
# ---------------------------------------------------------------------------


def _encode_segment(
    msg: ParsedMessage, seg_index: int, seps: tuple[str, str, str, str, str]
) -> str:
    """Rebuild one segment's ``\\r``-line raw text from its (possibly lazy) state.

    A still-lazy segment returns its cached raw line verbatim (no re-join needed — it was never
    touched). MSH/BHS/FHS rejoin with the hidden separator offset: ``id + MSH1 + MSH2 + MSH1 +
    field_sep.join(rest)``, mirroring ``hl7.Segment.__str__``, or ``id + MSH1 + MSH2`` alone when
    the line had no separator after MSH-2 (:func:`_join_header`). A field entry that componentized is
    re-joined from its raw ``text`` (writes update that text, so it is authoritative).
    """
    lazy_raw = msg["_lazy"].get(seg_index)
    if lazy_raw is not None:
        return lazy_raw

    seg = msg["segments"][seg_index]
    fields = seg["fields"]
    if not fields:
        return seg["id"]  # empty/blank segment

    field_sep = seps[0]
    texts = [_field_text(f) if not isinstance(f, str) else f for f in fields]
    if seg["id"] in HEADER_IDS and len(texts) >= 3:
        return _join_header(texts, field_sep)
    return field_sep.join(texts)


def _join_header(
    texts: list[str], field_sep: str, convert: Callable[[str], str] | None = None
) -> str:
    """Rejoin a split MSH/BHS/FHS line: ``[id, MSH-1 (field sep), MSH-2 (enc chars), MSH-3, ...]``,
    with ``convert`` applied to MSH-3 onward. With no MSH-3 entry the line had no separator after
    MSH-2, so none is written (see :func:`_parse_msh`)."""
    head = texts[0] + texts[1] + texts[2]
    if len(texts) == 3:
        return head
    rest = texts[3:] if convert is None else map(convert, texts[3:])
    return head + texts[1] + field_sep.join(rest)


def encode(msg: ParsedMessage) -> str:
    """Serialize back to a ``\\r``-delimited HL7 string (with the trailing ``\\r``).

    Returns the cached ``raw`` when the message is clean; otherwise rebuilds every segment from state
    and re-caches. Matches ``str(hl7.Message)``: segments joined on ``\\r`` plus a single trailing
    ``\\r``.
    """
    cached = msg["raw"]
    if cached is not None:
        return cached
    seps = msg["seps"]
    lines = [_encode_segment(msg, i, seps) for i in range(len(msg["segments"]))]
    rebuilt = "\r".join(lines) + "\r"
    msg["raw"] = rebuilt
    return rebuilt


def _encode_segment_raw_separators(
    msg: ParsedMessage, seg_index: int, seps: tuple[str, str, str, str, str]
) -> str:
    """Rebuild one segment's ``\\r``-line, emitting the four reserved structural separators as RAW bytes
    (BACKLOG #107) — the raw-separator sibling of :func:`_encode_segment`.

    Every data field/leaf runs through :func:`unescape_separators` (``\\F\\ \\S\\ \\R\\ \\T\\`` → the
    message's own field/component/repetition/subcomponent char). **MSH/BHS/FHS MSH-1 and MSH-2 are left
    untouched** — MSH-2 literally carries the escape char, so running the codec over it would corrupt the
    header; only the real fields (index 3+) are transformed. A still-lazy non-MSH segment's raw line has
    real field separators (which pass through) and escaped structurals inside its leaves (which convert),
    so the codec is applied to the whole line safely.
    """
    seg = msg["segments"][seg_index]
    seg_id = seg["id"]
    field_sep = seps[0]
    if seg_id in HEADER_IDS:
        # Header segments are always split eagerly (never lazy); MSH-1/MSH-2 stay raw, fields 3+ convert.
        fields = seg["fields"]
        texts = [_field_text(f) if not isinstance(f, str) else f for f in fields]
        if len(texts) >= 3:
            return _join_header(texts, field_sep, lambda t: unescape_separators(t, seps))
        return field_sep.join(texts)
    lazy_raw = msg["_lazy"].get(seg_index)
    if lazy_raw is not None:
        return unescape_separators(lazy_raw, seps)
    fields = seg["fields"]
    if not fields:
        return seg_id  # empty/blank segment
    texts = [_field_text(f) if not isinstance(f, str) else f for f in fields]
    return field_sep.join(unescape_separators(t, seps) for t in texts)


def encode_raw_separators(msg: ParsedMessage) -> str:
    """Serialize like :func:`encode`, but emit the four reserved **structural** separators as RAW bytes
    instead of their ``\\F\\ \\S\\ \\R\\ \\T\\`` escape sequences (BACKLOG #107).

    This is the per-outbound escape-hatch for a partner that cannot decode HL7 escapes. Each data leaf's
    structural escape is converted to the message's own field/component/repetition/subcomponent character
    (read from MSH via :func:`unescape_separators`); real separators and MSH-1/MSH-2 are untouched, and no
    other escape (``\\E\\``, hex, rich-text) is expanded. The result is deliberately **non-conformant** —
    a formerly-escaped ``^`` now reads as a component separator — which is the whole point. When the message
    carries no structural escapes the output is **byte-identical** to :func:`encode`. Always rebuilds (the
    raw cache is the escaped form), so it never poisons a later :func:`encode`."""
    seps = msg["seps"]
    lines = [_encode_segment_raw_separators(msg, i, seps) for i in range(len(msg["segments"]))]
    return "\r".join(lines) + "\r"


def encode_with_separators(msg: ParsedMessage, target: tuple[str, str, str, str, str]) -> str:
    """Serialize ``msg`` with a different set of delimiters, rewriting MSH-2 to advertise them.

    ``target`` is ``(field, component, repetition, subcomponent, escape)``, the same order as
    :func:`separators`. Each data field is rewritten with a character map from the message's own
    repetition, component, subcomponent and escape characters to the target ones. That equals splitting
    the field on its separators and re-joining with the targets, because a split leaf holds no source
    separator. A character above U+007F is never touched, so it passes through byte for byte.

    **A leaf reads the same after the rewrite as it did before** (ADR 0206 rule 4). The sender chooses
    the source separators, so a character that is plain data under them may be a delimiter under the
    target set, and carried raw it would become structure the Router and Handler never saw. So:

    * a target delimiter sitting literally in a leaf is escaped with the target escape character, the
      target field, component, repetition, subcomponent and escape characters becoming ``F``, ``S``,
      ``R``, ``T`` and ``E`` escapes;
    * a separator escape (``F``, ``S``, ``R``, ``T``, ``E``) is decoded against the source set and
      re-escaped against the target set, because its letter names a different character there;
    * an escape character nothing closes is data, as :func:`unescape` reads it, so it and the text
      after it are written as data under the target set;
    * any other escape sequence (``H``, ``N``, ``Xhh``, ``.br`` and the rest) keeps its text under the
      target escape character.

    At least these values the target set cannot represent raise :class:`DelimiterRewriteRefused`:
    an escape sequence other than the five separator escapes whose text holds a target delimiter, a
    segment id holding the target field separator, and, with a target set unlike the source set, a
    ``BHS`` or ``FHS`` line whose field 1 or 2 holds text :func:`_header_encoding` cannot carry. A
    field holding no source escape character takes a single ``str.translate`` that also escapes its
    data characters, and every field takes the plain one when the target set equals the source set.

    Where two source separators are the same character, the one split first wins: repetition, then
    component, then subcomponent, the order python-hl7 split them, as the python-hl7 tree walk this
    replaced did (``transports/mllp.py`` ``reencode_delimiters``). The segment id is kept verbatim.
    Every ``MSH`` line has its MSH-2 written as the four target encoding characters, whatever it
    held. When the target set differs, a ``BHS`` or ``FHS`` header has its field 2 rewritten the
    same way, so a batch or file header advertises the delimiters its message is written in
    (BACKLOG #5802); :func:`_header_encoding` says which field 2 it refuses. When the target set
    equals the source set, a ``BHS`` or ``FHS`` header's fields 1 and 2 are written as they came.
    Blank segment lines are kept.

    Raises ``ValueError`` when the message's own field, component, repetition and subcomponent
    characters are not four distinct characters. Such a header cannot say which structure a character
    marks, so it is refused rather than rewritten. python-hl7 refused the same headers.
    """
    t_field, t_comp, t_rep, t_sub, t_esc = target
    s_field, s_comp, s_rep, s_sub, s_esc = msg["seps"]
    if len({s_field, s_comp, s_rep, s_sub}) != 4:
        raise ValueError(
            "the message's field, component, repetition and subcomponent separators repeat"
        )
    # Source separator to target separator, then the escape character; a separator ranks first.
    structure: dict[str, str] = {}
    for source, dest in ((s_rep, t_rep), (s_comp, t_comp), (s_sub, t_sub)):
        structure.setdefault(source, dest)
    table = {ord(source): dest for source, dest in structure.items()}
    table.setdefault(ord(s_esc), t_esc)
    # The same set on both sides changes no leaf, so one translate is exact. Any difference can make
    # a literal character a target delimiter, or give a separator escape's letter a new meaning.
    same_set = tuple(msg["seps"]) == tuple(target)
    rewrite: Callable[[str], str] = (
        operator.methodcaller("translate", table)
        if same_set
        else _LeafRewrite(table, structure, msg["seps"], target)
    )
    lines: list[str] = []
    for index, seg in enumerate(msg["segments"]):
        _ensure_split(msg, index)
        texts = [_field_text(f) for f in seg["fields"]]
        if not texts:
            lines.append(seg["id"])
            continue
        if seg["id"] == "MSH" and len(texts) >= 3:
            # MSH keeps the handling it had before BACKLOG #5802: MSH-2 always becomes the four
            # target characters, with no refusal.
            parts = ["MSH", t_comp + t_rep + t_esc + t_sub]
            tail = texts[3:]
        elif seg["id"] in ("BHS", "FHS") and len(texts) >= 3:
            if same_set:
                # Nothing to translate in fields 1 and 2, so the header keeps its own bytes.
                lines.append(_join_header([*texts[:3], *map(rewrite, texts[3:])], t_field))
                continue
            # Field 1 is the field separator the join writes, so only field 2 is a part.
            parts = [seg["id"], _header_encoding(texts[1], texts[2], msg["seps"], target)]
            tail = texts[3:]
        else:
            if t_field in texts[0]:
                raise DelimiterRewriteRefused(
                    "a segment id holds the target field separator, which would split it"
                )
            parts = [texts[0]]
            tail = texts[1:]
        parts.extend(rewrite(text) for text in tail)
        lines.append(t_field.join(parts))
    return "\r".join(lines) + "\r"


def _header_encoding(
    field_1: str,
    field_2: str,
    source: tuple[str, str, str, str, str],
    target: tuple[str, str, str, str, str],
) -> str:
    """Field 2 of a ``BHS`` or ``FHS`` line rewritten for :func:`encode_with_separators`.

    A field 2 that is the source encoding characters, a leading part of them, or empty becomes the
    four target characters. One character after the four is kept as the v2.7 truncation character
    when it is printable, not a space, and not a source or target delimiter. Any other field 2, or
    a field 1 that is not the source field separator, raises :class:`DelimiterRewriteRefused`
    (BACKLOG #5802): rewriting it would lose text, or write a character the receiver would read as
    structure."""
    s_field, s_comp, s_rep, s_sub, s_esc = source
    t_field, t_comp, t_rep, t_sub, t_esc = target
    s_enc = s_comp + s_rep + s_esc + s_sub
    t_enc = t_comp + t_rep + t_esc + t_sub
    if field_1 == s_field:
        if s_enc.startswith(field_2):
            return t_enc
        truncation = field_2[len(s_enc) :]
        if (
            field_2.startswith(s_enc)
            and len(truncation) == 1
            and truncation.isprintable()
            and not truncation.isspace()
            and truncation not in s_field + s_enc + t_field + t_enc
        ):
            return t_enc + truncation
    raise DelimiterRewriteRefused(
        "a batch or file header's field separator or encoding characters are not ones the "
        "rewrite can carry, so the rewrite would lose text"
    )


#: How many distinct escape sequences one :class:`_LeafRewrite` remembers. A real message repeats a
#: handful; the cap keeps a field of many distinct ones from building a table as large as itself.
_SEQUENCE_CACHE_MAX = 64


class _LeafRewrite:
    """The per-field rewrite :func:`encode_with_separators` uses when a single translate would change
    what a receiver reads: some target delimiter is data under the source set, or a separator escape
    means a different character under the target set.

    ``table`` is the whole-field ``str.translate`` map and ``structure`` the source-to-target
    separator map (checked before the escape character, as ``table`` ranks them). ``source`` and
    ``target`` are the two separator sets, each ``(field, component, repetition, subcomponent,
    escape)``, the order of the ``F``, ``S``, ``R``, ``T`` and ``E`` escapes."""

    def __init__(
        self,
        table: dict[int, str],
        structure: dict[str, str],
        source: tuple[str, str, str, str, str],
        target: tuple[str, str, str, str, str],
    ) -> None:
        self._structure = structure
        self._s_esc = source[4]
        self._t_esc = t_esc = target[4]
        # Each separator escape letter to the source character it stands for.
        self._decode = dict(zip("FSRTE", source, strict=True))
        # Each target delimiter to the escape that carries it as data under the target set.
        self._target_codes: dict[str, str] = {}
        for code, char in zip("FSRTE", target, strict=True):
            self._target_codes.setdefault(char, code)
        # The characters that are data under the source set and a delimiter under the target set. A
        # source separator or the source escape character is never data in a field's text (and the
        # field separator never appears in it at all), so each is left out.
        self._codes = {c: k for c, k in self._target_codes.items() if c not in source}
        # Each target delimiter to its escape, for the text after an escape character nothing closes.
        self._escape_table = {ord(c): t_esc + k + t_esc for c, k in self._target_codes.items()}
        # A field holding no source escape character is structure and plain data only, so one
        # translate maps its separators and escapes its data characters at once.
        self._data_table = {**table, **{ord(c): self._escape_table[ord(c)] for c in self._codes}}
        # Where the escape character is also a separator the separator wins, so only the character
        # walk reads it right; a split on the escape character would read it the other way.
        self._walks = self._s_esc in structure
        self._separators = tuple(structure)
        self._unclosed_head = self._data(self._s_esc)
        # A message repeats few distinct escape sequences (a line break, one separator), so each is
        # rewritten once per message. Capped, so a field of many distinct sequences cannot grow it.
        self._sequences: dict[str, str] = {}

    def _holds_code(self, text: str) -> bool:
        # At most five characters, each a C-level substring scan; no pattern is built from config.
        return any(char in text for char in self._codes)

    def _data(self, char: str) -> str:
        """``char`` as data under the target set: its escape when it is a target delimiter."""
        code = self._target_codes.get(char)
        return char if code is None else self._t_esc + code + self._t_esc

    def __call__(self, text: str) -> str:
        if self._s_esc not in text:
            return text.translate(self._data_table)
        if self._walks:
            return self._walk(text)
        # Split on the escape character, so only the escape sequences are handled one at a time and
        # the text between them takes the same single translate as a field with none. That keeps a
        # large field near translate speed; a walk character by character was about 50 times slower.
        # Each piece after the first is the text after an escape character: an escape sequence when
        # the next escape character closes it before any separator, otherwise data up to the
        # separator, or to the end of the field, after which the text is plain again.
        pieces = text.split(self._s_esc)
        table, sequences = self._data_table, self._sequences
        out = [pieces[0].translate(table)]
        last = len(pieces) - 1
        i = 1
        while i <= last:
            run = pieces[i]
            cut = self._first_separator(run)
            if cut == len(run) and i < last:
                rewritten = sequences.get(run)
                if rewritten is None:
                    rewritten = self._sequence(run)
                    if len(sequences) < _SEQUENCE_CACHE_MAX:
                        sequences[run] = rewritten
                out.append(rewritten)
                out.append(pieces[i + 1].translate(table))
                i += 2
            else:
                out.append(self._unclosed(run[:cut]))
                out.append(run[cut:].translate(table))
                i += 1
        return "".join(out)

    def _first_separator(self, text: str) -> int:
        """The index of the first source separator in ``text``, or its length when it holds none.
        At most three C-level scans."""
        first = len(text)
        for separator in self._separators:
            index = text.find(separator, 0, first)
            if index >= 0:
                first = index
        return first

    def _walk(self, text: str) -> str:
        """The rewrite read one character at a time. Used only when the escape character is also a
        separator, where the separator wins, as the parser reads it, and a split on the escape
        character would read it the other way."""
        structure, s_esc, data = self._structure, self._s_esc, self._data
        out: list[str] = []
        run: list[str] | None = None  # the text of an open escape sequence
        for char in text:
            if char in structure:
                if run is not None:  # an escape nothing closed ends with its leaf
                    out.append(self._unclosed("".join(run)))
                    run = None
                out.append(structure[char])
            elif run is not None:
                if char == s_esc:
                    out.append(self._sequence("".join(run)))
                    run = None
                else:
                    run.append(char)
            elif char == s_esc:
                run = []
            else:
                out.append(data(char))
        if run is not None:
            out.append(self._unclosed("".join(run)))
        return "".join(out)

    def _sequence(self, text: str) -> str:
        """A closed escape sequence, rewritten for the target set. A separator escape (``F``, ``S``,
        ``R``, ``T``, ``E``) is decoded against the source set and re-escaped against the target, so
        the receiver reads the character the engine read. Any other sequence keeps its text under the
        target escape character, which only works while that text holds no target delimiter."""
        decoded = self._decode.get(text)
        if decoded is not None:
            return self._data(decoded)
        if self._holds_code(text):
            raise DelimiterRewriteRefused(
                "an escape sequence other than F, S, R, T or E holds a target delimiter, which the "
                "target set cannot carry inside a sequence"
            )
        return self._t_esc + text + self._t_esc

    def _unclosed(self, run: str) -> str:
        # unescape() keeps an escape character nothing closes as data, with the text after it. So
        # both are written as data under the target set: the source escape character and each
        # character after it, each escaped where it is a target delimiter. ``run`` holds neither the
        # escape character nor a separator, so one translate does it.
        return self._unclosed_head + run.translate(self._escape_table)
