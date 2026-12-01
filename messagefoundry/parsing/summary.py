# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.
"""

from __future__ import annotations

from messagefoundry.controlchars import has_control_char
from messagefoundry.parsing.peek import Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}

#: Every character of the :mod:`messagefoundry.controlchars` alphabet, paired with a hex escape
#: (BACKLOG #2823). ``Peek.field`` unescapes, so a sender's ``\X00\``, ``\X0B\`` or ``\X1C\``
#: would otherwise reach the stored summary as a raw NUL, which PostgreSQL refuses in a text
#: column, or as an MLLP frame byte. Scanned to U+00FF only, the most ``\Xhh\`` can carry: a
#: widening of that alphabet past U+00FF (to line separators or bidi controls, say) would NOT
#: reach here, and a raw such character a sender sent unescaped would reach the summary.
#:
#: The escape is always written with a backslash, whatever escape character the message's MSH-2
#: names, and one per character. So the summary is display text, not the sender's bytes: a field
#: that held the literal text ``\X00\`` (sent as ``\E\X00\E\``) reads the same as one that held a
#: NUL, and a raw TAB the sender sent unescaped reads as ``\X09\``.
_SUMMARY_ESCAPES: tuple[tuple[str, str], ...] = tuple(
    (chr(code), f"\\X{code:02X}\\") for code in range(0x100) if has_control_char(chr(code))
)

_ESCAPE_OF: dict[str, str] = dict(_SUMMARY_ESCAPES)

#: How many characters the escapes may add to a summary, whatever its length (BACKLOG #2823).
#: Each escape is five characters for one, and the summary is built on the pre-ACK path from
#: fields the peek's growth budget bounds as unescaped, so an unbounded re-escape would let one
#: small message cost up to five times what that budget allows. A constant keeps the extra cost
#: fixed: 262,144 control characters escape whole, which no real summary nears.
_ESCAPED_GROWTH = 1024 * 1024

#: How much of the summary each step of the pass escapes at once.
_CHUNK = 64 * 1024


def _escape_controls(text: str) -> str:
    """``text`` with each control character written as its escape.

    **At most :data:`_ESCAPED_GROWTH` characters longer than ``text``.** Past that the summary is
    cut, at the end of the last whole escape or character that fits, with no marker; only a
    summary holding more than 262,144 control characters reaches it. Below it nothing is cut.

    One linear pass, a chunk at a time: each chunk is escaped with one ``str.replace`` per control
    character it holds, and only the chunk where the cap falls is walked a character at a time.
    ``str.translate`` with multi-character replacements ran in quadratic time on a field of
    millions of them. The peak is the output plus one chunk."""
    if not any(char in text for char, _ in _SUMMARY_ESCAPES):
        return text
    limit = len(text) + _ESCAPED_GROWTH
    pieces: list[str] = []
    size = 0
    for start in range(0, len(text), _CHUNK):
        chunk = text[start : start + _CHUNK]
        escaped = chunk
        for char, escape in _SUMMARY_ESCAPES:
            if char in escaped:
                escaped = escaped.replace(char, escape)
        if size + len(escaped) <= limit:
            pieces.append(escaped)
            size += len(escaped)
            continue
        for char in chunk:
            piece = _ESCAPE_OF.get(char, char)
            if size + len(piece) > limit:
                break
            pieces.append(piece)
            size += len(piece)
        break
    return "".join(pieces)


def _patient_name(peek: Peek) -> str | None:
    family = peek.field("PID-5.1")
    given = peek.field("PID-5.2")
    if family and given:
        return f"{family}, {given}"
    return family


def summarize(peek: Peek) -> str:
    """e.g. ``MRN 100001 · DOE, JANE`` (+ ``· Order 12345 · Acc 67890`` for ORM/ORU).

    Each C0 control character (U+0000-U+001F) and DEL (U+007F) in a field is written as a hex
    escape, so the summary holds none of those (BACKLOG #2823). C1 control characters
    (U+0080-U+009F), such as a NEL or an 8-bit CSI a sender's ``\\X85\\`` or ``\\X9B\\`` decodes
    to, are NOT escaped and can reach the summary raw. :data:`_SUMMARY_ESCAPES` says what the
    escaping leaves ambiguous."""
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
