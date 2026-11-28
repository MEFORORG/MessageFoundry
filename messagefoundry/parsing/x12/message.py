# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A mutable X12 message — read and set elements by path, then re-encode (the HL7
:class:`~messagefoundry.parsing.message.Message` analog for X12 EDI).

Field paths use ``SEG-EE[.CC]`` syntax: a 2–3 char segment id, the 1-based element index (element 0
is the segment tag, so ``NM1-03`` is the 3rd element of an ``NM1``; ``ISA-06`` the interchange sender
id), and an optional 1-based component index. Reads/writes address the **first** occurrence of a
segment unless ``occurrence=`` is given. In a repeating element (from 00501, where ISA-11 is the
repetition separator) a component path addresses the **first** repetition unless ``repetition=``
names another, and a write keeps the rest; before 00501, on a 00501 header still carrying the legacy
ISA-11 ``U`` or any other letter or digit there, and in the ISA, the model splits on no repetition
separator, so a component path reads across the whole element and only repetition 1 exists; a write
on such a 00501 header still refuses a value holding that ISA-11 character. A whole-element read returns the raw element, every
repetition included, unless ``repetition=`` names one; a whole-element write refuses the repetition
separator, so it replaces the element with one repetition, or with ``repetition=`` replaces just that
repetition. All structure is rebuilt with the interchange's **own** discovered
delimiters (never hardcoded), and a write rejects values carrying a delimiter so it can't inject
new structure. Re-encoding uses the discovered delimiters only, so it is **not** guaranteed
byte-identical when the source carried cosmetic whitespace between segments (the store keeps the raw
verbatim — this model is for transforms). Pure: no I/O, no engine imports.
"""

from __future__ import annotations

import re

from messagefoundry.parsing.x12.delimiters import (
    _ISA_ELEMENT_WIDTHS,
    _REPETITION_MIN_VERSION,
    Delimiters,
    discover_delimiters,
    find_isa_start,
    iter_segments,
)
from messagefoundry.parsing.x12.errors import X12PeekError

__all__ = ["X12Message"]

# SEG-EE[.CC] — segment id (2–3 chars, alpha then alphanumerics), 1-based element, optional component.
_X12_PATH = re.compile(r"^(?P<seg>[A-Z][A-Z0-9]{1,2})-(?P<elem>\d+)(?:\.(?P<comp>\d+))?$")
# Segment ids whose addition/removal would corrupt the interchange envelope.
_ENVELOPE_SEGMENTS = {"ISA", "IEA"}
# Interchange-level control segments, which a default add puts before the first functional group.
_INTERCHANGE_LEVEL_SEGMENTS = {"TA1", "ISB"}

# The ISA is fixed-width: X12Peek, the frame reader and every partner read it at fixed BYTE offsets,
# so a write there has to keep each element at its width, in ASCII (vault BACKLOG #2785). ISA-11 (the
# repetition separator from 00501) and ISA-16 (the component separator) hold delimiters this model
# has already split on, so a write to either is refused rather than leaving the cached delimiters out
# of step. Before 00501 ISA-11 is data (the standards identifier) and may be written; an ISA-12 write
# that would turn it into a delimiter, or back, is refused below.
_ISA_REPETITION = 11
_ISA_COMPONENT = 16
# Only the free-text ids and authorization/security information (ISA-02/04/06/08) are space-padded.
# Every other element is a code, date, time, version or number with one exact width, where a padded
# short value would be malformed data, so a short value there is refused.
_ISA_PADDED_ELEMENTS = frozenset({2, 4, 6, 8})
# Date, time, version, control number and acknowledgment flag are digits only.
_ISA_NUMERIC_ELEMENTS = frozenset({9, 10, 12, 13, 14})
_ISA_VERSION = 12
# The interchange control number is numeric (N0): a short one is zero-padded on the left.
_ISA_CONTROL_NUMBER = 13


def _check_repetition(repetition: int | None) -> None:
    if repetition is not None and repetition < 1:
        raise ValueError("repetition is 1-based (>= 1)")


def _parse_path(path: str) -> tuple[str, int, int | None]:
    m = _X12_PATH.match(path)
    if not m:
        raise X12PeekError(f"invalid X12 field path: {path!r}")
    elem = int(m["elem"])
    if elem < 1:
        raise X12PeekError(f"X12 element index is 1-based (>= 1): {path!r}")
    comp = int(m["comp"]) if m["comp"] else None
    if comp is not None and comp < 1:
        raise X12PeekError(f"X12 component index is 1-based (>= 1): {path!r}")
    return m["seg"], elem, comp


class X12Message:
    """A parsed X12 interchange you can read (``msg["NM1-03"]``), mutate (``msg["BHT-06"] = "RP"``),
    and re-encode (``msg.encode()``)."""

    def __init__(self, segments: list[list[str]], delimiters: Delimiters) -> None:
        self._segments = segments
        self._delims = delimiters

    @classmethod
    def parse(cls, raw: str | bytes) -> X12Message:
        """Parse the interchange starting ``raw`` (after leading whitespace/BOM) into a mutable model.

        Raises :class:`X12PeekError` if the ISA header is not parseable."""
        if isinstance(raw, (bytes, bytearray)):
            raw = bytes(raw).decode("utf-8", "replace")
        isa = find_isa_start(raw)
        delims = discover_delimiters(raw, isa)
        return cls(list(iter_segments(raw, isa, delims)), delims)

    @property
    def delimiters(self) -> Delimiters:
        return self._delims

    # --- read ----------------------------------------------------------------

    def get(self, path: str, *, occurrence: int = 1, repetition: int | None = None) -> str | None:
        """Value at ``path`` (``"ISA-06"``, ``"NM1-03"``, ``"NM1-03.1"``), or None if absent/empty.
        ``occurrence`` (1-based) selects which segment of that id to read. ``repetition`` (1-based)
        selects one repetition of the element; without it a component is read from the first
        repetition and a whole-element path returns every repetition (the module docstring names
        where there is no repetition separator, so only repetition 1 exists). Raises ``ValueError``
        for a ``repetition`` below 1."""
        seg_id, elem, comp = _parse_path(path)
        _check_repetition(repetition)
        seg = self._nth_segment(seg_id, occurrence)
        if seg is None or elem >= len(seg):
            return None
        value = seg[elem]
        if comp is None and repetition is None:
            return value or None
        reps, _ = self._repetitions(seg_id, value)
        index = 1 if repetition is None else repetition
        if index > len(reps):
            return None
        target = reps[index - 1]
        if comp is None:
            return target or None
        comps = target.split(self._delims.component)
        return (comps[comp - 1] or None) if comp <= len(comps) else None

    def __getitem__(self, path: str) -> str | None:
        return self.get(path)

    def segment_ids(self) -> list[str]:
        """Ordered segment ids, e.g. ``["ISA", "GS", "ST", "BHT", …, "IEA"]``."""
        return [seg[0] for seg in self._segments]

    def count_segments(self, segment_id: str) -> int:
        """How many segments of ``segment_id`` the interchange has (0 if none)."""
        return sum(1 for seg in self._segments if seg[0] == segment_id)

    # --- mutate --------------------------------------------------------------

    def set(
        self, path: str, value: str, *, occurrence: int = 1, repetition: int | None = None
    ) -> None:
        """Write ``value`` at ``path``, extending the element/components as needed. A component
        write goes into the element's first repetition, or the one ``repetition`` (1-based) names,
        and keeps the others; a whole-element write with ``repetition`` replaces just that
        repetition. Repetitions up to it are added empty as needed. ``ValueError`` is raised for a
        ``repetition`` below 1, or above 1 where there is no repetition separator.

        ``value`` may not contain the element or repetition separator or a segment terminator
        character (incl. CR/LF), nor, in a component write, the component separator — that would
        inject new structure — and raises ``ValueError`` if it does. Raises ``KeyError`` if the
        target segment occurrence is absent.

        An ``ISA`` write keeps the header's fixed width: a short ``ISA-02``/``04``/``06``/``08`` is
        space-padded on the right and a short all-digit ``ISA-13`` zero-padded on the left, and
        ``ValueError`` is raised for any other short value, an over-length or non-ASCII value, the
        component separator, a control character, a non-digit ``ISA-09``/``10``/``12``/``13``/``14``,
        a component path, an element past ``ISA-16``, a write to ``ISA-16`` or (from 00501) ``ISA-11``
        (they hold delimiters), or an ``ISA-12`` that would change whether ``ISA-11`` is the
        repetition separator. ``IEA-02`` is not changed with
        ``ISA-13``; set both, or the interchange fails its trailer check."""
        seg_id, elem, comp = _parse_path(path)
        _check_repetition(repetition)
        if repetition is not None and repetition > 1 and self._repetition_sep(seg_id) is None:
            raise ValueError(f"{seg_id} has no repetition separator here; only repetition 1")
        # An ISA element is simple, so the component separator is refused there as it is in a
        # component write.
        self._reject_delimiters(value, whole_element=comp is None and seg_id != "ISA")
        if seg_id == "ISA":
            value = self._fit_isa_element(elem, comp, value)
        seg = self._nth_segment(seg_id, occurrence)
        if seg is None:
            where = f"{seg_id!r}" + (f" occurrence {occurrence}" if occurrence > 1 else "")
            raise KeyError(f"cannot set absent segment {where}")
        while len(seg) <= elem:
            seg.append("")
        if comp is None and repetition is None:
            seg[elem] = value
            return
        reps, rep_sep = self._repetitions(seg_id, seg[elem])
        index = 1 if repetition is None else repetition
        while len(reps) < index:
            reps.append("")
        if comp is None:
            reps[index - 1] = value
        else:
            target = reps[index - 1]
            comps = target.split(self._delims.component) if target else []
            while len(comps) < comp:
                comps.append("")
            comps[comp - 1] = value
            reps[index - 1] = self._delims.component.join(comps)
        seg[elem] = (rep_sep or "").join(reps)

    def set_data(
        self, path: str, value: str, *, occurrence: int = 1, repetition: int | None = None
    ) -> None:
        """Write ``value`` at ``path`` as data, under the name the HL7 ``Message`` gives its data
        write (ADR 0206).

        This is :meth:`set`, except that a whole element also refuses the component separator,
        so the value stays one component. X12 has no escape, so refusing is the only way to keep
        it data. The Steps view writes a Set Field template that reads a component path as
        ``msg.set_data``, and it cannot tell an X12 handler from an HL7 one. Without this name
        that line raised ``AttributeError`` on every X12 message. The value reaches this method
        already built, so it cannot tell a separator the author typed from one a read returned.
        The Steps view keeps ``set`` only for the HL7 separators (ADR 0206 amendment 2026-10-04),
        so a template whose own text holds the component separator raises here, whether the
        author meant a composite or data. A bad path fails first, as it does under :meth:`set`."""
        _parse_path(path)
        self._reject_delimiters(value, whole_element=False)
        self.set(path, value, occurrence=occurrence, repetition=repetition)

    def __setitem__(self, path: str, value: str) -> None:
        self.set(path, value)

    def add_segment(self, line: str, *, index: int | None = None) -> None:
        """Add a whole segment from a raw ``line`` like ``"REF*EI*123456789"`` (split on the
        interchange's own element separator). It must be a single segment (no terminator/CR/LF) with a
        valid 2–3 char id, and may not be an envelope segment (``ISA``/``IEA``).

        By default it goes where its kind belongs, as below. Where the search below finds nothing,
        it goes just before the ``IEA``, or last where there is no ``IEA``:

        * a data segment, at the end of the interchange's **last** transaction set only: just
          before the first ``SE``, ``GE`` or ``GS`` after the last ``ST``. A loop of default adds
          therefore puts every segment in that one set; pass ``index`` to reach another set. With
          no ``ST`` (a ``TA1`` interchange, say), just before the ``IEA``;
        * an ``ST`` or ``SE``, just before the ``GE`` of the last group (after the last ``GS``);
        * a ``GS`` or ``GE``, just before the ``IEA``;
        * a ``TA1`` or ``ISB``, just before the first ``GS``.

        Pass a 1-based ``index`` to insert it after that many segments (``1`` = just after the
        ISA). An ``index`` that would place it after the ``IEA`` is refused (BACKLOG #5809): the
        transport's frame reader would discard a segment there as noise,
        :func:`~messagefoundry.parsing.x12.interchange.split` would return it as an element of its
        own, and a parse of the interchange would leave it out. Before the ``IEA``, ``index`` is
        not checked against the envelopes, so a position outside every ``ST``/``SE`` is accepted.
        No count is updated: ``SE-01``, ``GE-01`` and ``IEA-01`` keep their values, so set them,
        or the interchange fails its trailer check. Raises ``ValueError`` on a malformed
        line/index."""
        for ch in self._delims.segment + "\r\n":
            if ch in line:
                raise ValueError("add_segment takes one segment line (no terminator/CR/LF)")
        fields = line.split(self._delims.element)
        seg_id = fields[0]
        if not re.fullmatch(r"[A-Z][A-Z0-9]{1,2}", seg_id):
            raise ValueError(f"segment must begin with a 2-3 char id, got {seg_id!r}")
        if seg_id in _ENVELOPE_SEGMENTS:
            raise ValueError(f"refusing to add an envelope segment {seg_id!r}")
        segments = self._segments
        # The first IEA closes the interchange: a segment after it is outside the frame.
        last = next((i for i, seg in enumerate(segments) if seg[0] == "IEA"), len(segments))
        if index is None:
            index = _default_index(segments, seg_id, last)
        elif index < 1 or index > last:
            raise ValueError(f"index {index} out of range (1..{last})")
        segments.insert(index, fields)

    def delete_segments(self, segment_id: str) -> int:
        """Remove every segment with ``segment_id`` and return how many were removed. Refuses to delete
        an envelope segment (``ISA``/``IEA``)."""
        if segment_id in _ENVELOPE_SEGMENTS:
            raise ValueError(f"refusing to delete envelope segment {segment_id!r}")
        before = len(self._segments)
        self._segments = [seg for seg in self._segments if seg[0] != segment_id]
        return before - len(self._segments)

    # --- encode --------------------------------------------------------------

    def encode(self) -> str:
        """Serialize back to a delimited X12 string (each segment closed by the terminator)."""
        element, terminator = self._delims.element, self._delims.segment
        body = terminator.join(element.join(seg) for seg in self._segments)
        return body + terminator if body else body

    def __str__(self) -> str:
        return self.encode()

    # --- internals -----------------------------------------------------------

    def _nth_segment(self, segment_id: str, occurrence: int) -> list[str] | None:
        if occurrence < 1:
            raise ValueError("occurrence is 1-based (>= 1)")
        seen = 0
        for seg in self._segments:
            if seg[0] == segment_id:
                seen += 1
                if seen == occurrence:
                    return seg
        return None

    def _repetition_sep(self, segment_id: str) -> str | None:
        """The repetition separator for an element of ``segment_id``, or None where there is none:
        before 00501; in an ISA element, which is simple (ISA-11 holds the separator itself); and
        where a 00501 header carries a letter or digit in ISA-11, such as the legacy ``U``, which
        the parse tolerates and where splitting would cut ordinary data holding it."""
        rep = self._delims.repetition
        if not rep or rep.isalnum() or segment_id == "ISA":
            return None
        return rep

    def _repetitions(self, segment_id: str, value: str) -> tuple[list[str], str | None]:
        """``value`` split into its repetitions (BACKLOG #5922), with the separator to join them
        back; one repetition, the whole value, where :meth:`_repetition_sep` finds none."""
        rep = self._repetition_sep(segment_id)
        return (value.split(rep) if rep else [value]), rep

    def _fit_isa_element(self, elem: int, comp: int | None, value: str) -> str:
        """``value`` at ``ISA-elem``'s fixed width, or ``ValueError`` if it cannot be written there.
        The messages name the element and the lengths only, never the value."""
        name = f"ISA-{elem:02d}"
        if comp is not None:
            raise ValueError(
                f"{name} is a simple element of the fixed-width ISA; it has no components"
            )
        if elem > len(_ISA_ELEMENT_WIDTHS):
            raise ValueError(
                f"the ISA has {len(_ISA_ELEMENT_WIDTHS)} elements; {name} does not exist"
            )
        if elem == _ISA_COMPONENT or (
            elem == _ISA_REPETITION and self._delims.repetition is not None
        ):
            raise ValueError(f"{name} holds an interchange delimiter and cannot be set")
        if not (value.isascii() and value.isprintable()):
            # A non-ASCII character is one character but several bytes, so it would move every
            # byte offset after it; a control character is in no X12 character set.
            raise ValueError(
                f"{name} takes printable ASCII only; the fixed-width ISA is read by byte offset"
            )
        width = _ISA_ELEMENT_WIDTHS[elem - 1]
        if len(value) > width:
            raise ValueError(f"{name} is fixed at {width} characters; the value has {len(value)}")
        if elem in _ISA_NUMERIC_ELEMENTS and not value.isdigit():
            raise ValueError(f"{name} is numeric; digits only")
        if elem == _ISA_CONTROL_NUMBER:
            value = value.zfill(width)
        elif len(value) < width:
            if elem not in _ISA_PADDED_ELEMENTS:
                raise ValueError(
                    f"{name} must be exactly {width} characters; the value has {len(value)}"
                )
            value = value.ljust(width)
        if elem == _ISA_VERSION and (value >= _REPETITION_MIN_VERSION) != (
            self._delims.repetition is not None
        ):
            raise ValueError(
                f"{name} would change whether ISA-11 is the repetition separator "
                f"(it is from {_REPETITION_MIN_VERSION}); that would put the delimiters out of step"
            )
        return value

    def _reject_delimiters(self, value: str, *, whole_element: bool) -> None:
        forbidden = {self._delims.element, "\r", "\n"}
        forbidden.update(self._delims.segment)
        if self._delims.repetition:
            forbidden.add(self._delims.repetition)
        if not whole_element:
            forbidden.add(self._delims.component)
        present = sorted(ch for ch in forbidden if ch in value)
        if present:
            raise ValueError(
                f"X12 value may not contain delimiter character(s) {present!r}; "
                "it would inject new structure"
            )


def _default_index(segments: list[list[str]], seg_id: str, last: int) -> int:
    """Where :meth:`X12Message.add_segment` puts a ``seg_id`` segment given no index, ``last`` being
    the position of the interchange's ``IEA`` (or the end). See that method's docstring."""

    def first(ids: tuple[str, ...], lo: int) -> int:
        return next((i for i in range(lo, last) if segments[i][0] in ids), last)

    def final(seg: str) -> int | None:
        return next((i for i in range(last - 1, 0, -1) if segments[i][0] == seg), None)

    if seg_id in ("GS", "GE"):
        return last
    if seg_id in _INTERCHANGE_LEVEL_SEGMENTS:
        return first(("GS",), 1)
    if seg_id in ("ST", "SE"):
        gs = final("GS")
        return last if gs is None else first(("GE",), gs + 1)
    st = final("ST")
    return last if st is None else first(("SE", "GE", "GS"), st + 1)
