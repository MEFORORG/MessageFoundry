# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
r"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.

C0, DEL and C1 control characters never reach the summary as themselves (BACKLOG #2823).
``Peek.field`` decodes HL7 escapes, so a hex escape such as ``\X00\`` or ``\X1C\`` becomes a raw
NUL or frame byte. A raw NUL is store-hostile (Postgres refuses it in a text cell) and a frame byte
has no place in a display value, so each is replaced by ONE stand-in character: a C0 character or
DEL by its Unicode control picture (U+2400 to U+2421), which still says which byte it was, and a C1
character by U+FFFD. Tab is kept, as every other neutraliser here keeps it.

One character for one, deliberately. An escape several characters long would multiply a summary
that the message's escape budget already lets reach about 16 million characters, and the inject
path's summary bounds are measured on the unreplaced text. The raw message keeps the original
bytes. ``unescape`` itself is unchanged: other readers of a field want the decoded text. Other
invisible characters (format controls, line and paragraph separators) are not replaced here.
"""

from __future__ import annotations

from messagefoundry.parsing.peek import Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}

#: Each Unicode Cc character but tab to one stand-in (BACKLOG #2823): a C0 character or DEL to its
#: control picture, a C1 character to U+FFFD. One for one, so a pass is linear and the summary's
#: length is unchanged.
_CONTROL_STAND_INS = str.maketrans(
    {
        **{c: 0x2400 + c for c in range(0x20) if c != 0x09},
        0x7F: 0x2421,
        **dict.fromkeys(range(0x80, 0xA0), 0xFFFD),
    }
)


def _patient_name(peek: Peek) -> str | None:
    family = peek.field("PID-5.1")
    given = peek.field("PID-5.2")
    if family and given:
        return f"{family}, {given}"
    return family


def summarize(peek: Peek) -> str:
    """e.g. ``MRN 100001 · DOE, JANE`` (+ ``· Order 12345 · Acc 67890`` for ORM/ORU)."""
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

    return " · ".join(parts).translate(_CONTROL_STAND_INS)
