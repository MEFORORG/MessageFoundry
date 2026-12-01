# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.
"""

from __future__ import annotations

import re

from messagefoundry.controlchars import has_control_char
from messagefoundry.parsing.peek import Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}

#: Every character of the :mod:`messagefoundry.controlchars` alphabet, paired with a hex escape
#: (BACKLOG #2823). ``Peek.field`` unescapes, so a sender's ``\X00\``, ``\X0B\`` or ``\X1C\``
#: would otherwise reach the stored summary as a raw NUL, which PostgreSQL refuses in a text
#: column, or as an MLLP frame byte. Scanned to U+00FF, the most ``\Xhh\`` can carry, so a widening
#: of that alphabet reaches here too.
#:
#: The escape is always written with a backslash, whatever escape character the message's MSH-2
#: names, and one per character. So the summary is display text, not the sender's bytes: a field
#: that held the literal text ``\X00\`` (sent as ``\E\X00\E\``) reads the same as one that held a
#: NUL, and a raw TAB the sender sent unescaped reads as ``\X09\``.
_SUMMARY_ESCAPES: tuple[tuple[str, str], ...] = tuple(
    (chr(code), f"\\X{code:02X}\\") for code in range(0x100) if has_control_char(chr(code))
)
_ANY_CONTROL = re.compile("[" + "".join(re.escape(ch) for ch, _ in _SUMMARY_ESCAPES) + "]")

#: The length an escaped summary may always reach, however short the summary it came from.
_ESCAPED_FLOOR = 4096

#: How many characters one escape writes for one control character.
_ESCAPE_WIDTH = 5


def _escape_controls(text: str) -> str:
    """``text`` with each control character written as its escape.

    **Never longer than ``text`` or :data:`_ESCAPED_FLOOR`, whichever is more.** Each escape is five
    characters for one, and the summary is built on the pre-ACK path from fields the peek's growth
    budget bounds as unescaped, so an unbounded re-escape would let one small message cost five
    times what that budget allows. A summary whose escaped form would pass the limit keeps only
    the prefix whose escaped form is sure to fit, which is cut short; that happens only for a
    summary made mostly of control characters.

    One ``str.replace`` per character present, each linear: ``str.translate`` with
    multi-character replacements ran in quadratic time on a field of millions of them."""
    if _ANY_CONTROL.search(text) is None:
        return text
    present = [(char, escape) for char, escape in _SUMMARY_ESCAPES if char in text]
    limit = max(len(text), _ESCAPED_FLOOR)
    growth = (_ESCAPE_WIDTH - 1) * sum(text.count(char) for char, _ in present)
    if len(text) + growth > limit:
        text = text[: limit // _ESCAPE_WIDTH]
    for char, escape in present:
        text = text.replace(char, escape)
    return text


def _patient_name(peek: Peek) -> str | None:
    family = peek.field("PID-5.1")
    given = peek.field("PID-5.2")
    if family and given:
        return f"{family}, {given}"
    return family


def summarize(peek: Peek) -> str:
    """e.g. ``MRN 100001 · DOE, JANE`` (+ ``· Order 12345 · Acc 67890`` for ORM/ORU).

    A control character in a field is written as a hex escape, so the summary holds none
    (BACKLOG #2823); :data:`_SUMMARY_ESCAPES` says what that leaves ambiguous."""
    parts: list[str] = []

    mrn = peek.field("PID-3.1")
    if mrn:
        parts.append(f"MRN {mrn}")
    name = _patient_name(peek)
    if name:
        parts.append(name)

    if (peek.message_code or "") in _ORDER_TYPES:
        order = peek.field("ORC-2.1") or peek.field("OBR-2.1")  # placer order number
        accession = peek.field("OBR-3.1") or peek.field("ORC-3.1")  # filler / accession
        if order:
            parts.append(f"Order {order}")
        if accession:
            parts.append(f"Acc {accession}")

    return _escape_controls(" · ".join(parts))
