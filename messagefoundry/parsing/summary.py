# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
r"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.

C0 control characters and DEL never reach the summary as themselves (BACKLOG #2823).
``Peek.field`` decodes HL7 escapes, so a hex escape such as ``\X00\`` or ``\X1C\`` becomes a raw
NUL or frame byte. A raw NUL is store-hostile (Postgres refuses it in a text cell) and a frame byte
has no place in a display value, so each is replaced by ONE stand-in character, its Unicode control
picture (U+2400 to U+2421), which still says which byte it was. Tab is kept, as the log scrubber
keeps it. C1 code points are left as they are: ``unescape`` decodes a hex escape one byte per code
point, so a hex-escaped UTF-8 continuation byte lands there, and a stand-in would lose the byte.

One character for one, deliberately. An escape several characters long would multiply a summary
that the message's escape budget already lets reach about 16 million characters, and the inject
path's summary bounds are measured on the unreplaced text. The raw message keeps the original
bytes. ``unescape`` itself is unchanged: other readers of a field want the decoded text. Other
invisible characters (format controls, line and paragraph separators) are not replaced here.
"""

from __future__ import annotations

from messagefoundry.controlchars import has_control_char
from messagefoundry.parsing.peek import Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}

#: Each character of ``controlchars``' alphabet (C0 and DEL) but tab to its control picture
#: (BACKLOG #2823): U+2400 plus the code point for C0, U+2421 for DEL. One for one, so a pass is
#: linear and the summary's length is unchanged.
_CONTROL_STAND_INS = str.maketrans(
    {
        cp: 0x2421 if cp == 0x7F else 0x2400 + cp
        for cp in range(0x80)
        if has_control_char(chr(cp)) and cp != 0x09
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
