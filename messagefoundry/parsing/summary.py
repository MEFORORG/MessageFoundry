# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
r"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.

Control characters never reach the summary as themselves (BACKLOG #2823). ``Peek.field`` decodes
HL7 escapes, so a hex escape such as ``\X00\`` or ``\X1C\`` becomes a raw NUL or frame byte. A
raw NUL is store-hostile (Postgres refuses it in a text cell) and a frame byte has no place in a
one-line display value, so each such character is written back as the HL7 hex escape a sender
would use for it. A backslash is left as itself, so a sender's literal ``\X00\`` text reads the
same as an escaped NUL; the summary is a display value, and the raw message keeps the difference.
``unescape`` itself is unchanged: other readers of a field want the decoded text.
"""

from __future__ import annotations

from messagefoundry.parsing.peek import Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}

#: Every control character (Unicode category Cc: C0, DEL and C1) to its HL7 hex escape, so the
#: summary is one printable line on every store backend (BACKLOG #2823).
_CONTROL_ESCAPES = str.maketrans({c: f"\\X{c:02X}\\" for c in (*range(0x20), *range(0x7F, 0xA0))})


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

    return " · ".join(parts).translate(_CONTROL_ESCAPES)
