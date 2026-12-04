# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Build a short, human-readable message summary from a :class:`Peek`.

Computed once at ingest and stored in its own column (outside the serialized body) so the
search/list view never reparses HL7. PHI-bearing (MRN, patient name) — see the store's audit
note. Tolerant: any missing field is simply omitted.

The fields are read unescaped, so an HL7 hex escape such as ``\\X00\\`` arrives as a raw control
character. Each C0 control and DEL is written as its ``\\uXXXX`` escape before it reaches the
summary (vault BACKLOG #2823): a NUL is refused by a PostgreSQL text column, and the other controls
have no place in display text. The escape is applied here, before any store sees the value, so it
holds on every backend and on every caller's path. It never lifts the summary past the bound the
expansion budget sets (the raw body plus ``DEFAULT_MAX_MESSAGE_BYTES``): where escaping would,
each control is written as the one placeholder character U+FFFD instead.
"""

from __future__ import annotations

from messagefoundry.controlchars import escape_control_chars
from messagefoundry.parsing.peek import DEFAULT_MAX_MESSAGE_BYTES, Peek

__all__ = ["summarize"]

_ORDER_TYPES = {"ORM", "ORU"}


def _patient_name(peek: Peek) -> str | None:
    family = peek.field("PID-5.1")
    given = peek.field("PID-5.2")
    if family and given:
        return f"{family}, {given}"
    return family


def summarize(peek: Peek, *, limit: int | None = None) -> str:
    """e.g. ``MRN 100001 · DOE, JANE`` (+ ``· Order 12345 · Acc 67890`` for ORM/ORU).

    ``limit`` replaces the expansion budget's bound as the length the control escape may not lift
    the summary past; past it each control is the placeholder U+FFFD, so the summary keeps its
    unescaped length. A caller that stores a summary only up to a cap passes that cap."""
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

    # The escape writes six characters per control, so it is held to the bound the expansion budget
    # already sets on everything unescaped from this body: the raw text plus the fixed growth
    # allowance (enforce_expansion_budget). Past it each control becomes the placeholder U+FFFD.
    if limit is None:
        limit = len(peek.raw) + DEFAULT_MAX_MESSAGE_BYTES
    return escape_control_chars(" · ".join(parts), limit=limit)
