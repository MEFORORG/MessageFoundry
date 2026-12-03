# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The reference-snapshot key rules every store backend applies before its transaction (BACKLOG
#4917, #6613).

The rules here are refused on every backend, as ``SetState`` refuses such a state key, so a set
that breaks one fails the same way wherever it runs. Not every backend limit is here: SQL Server's
column widths stay its own ``_guard_reference_widths``. A leaf module, so each backend's
``write_reference_snapshot`` imports it at module level; ``store.base`` re-exports the two error
classes, and ``pipeline/dryrun.py`` runs the same rules in a preview.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from messagefoundry.controlchars import has_lone_surrogate

__all__ = [
    "ReferenceKeyCollision",
    "ReferenceSnapshotRefused",
    "refuse_unstorable_reference_keys",
]


class ReferenceSnapshotRefused(ValueError):
    """A reference snapshot refused before its transaction, because some store backend could not
    hold one of its keys exactly (BACKLOG #6613). The last-good snapshot stays active.

    The message holds the set name, the rule, key ordinals and a fixed remedy, never a key or a hash
    of one, so ``reference_sync`` logs it whole where it logs any other source error by class name
    only. An ordinal is the key's 0-based position in the snapshot as the source yielded it, not a
    file line number."""


class ReferenceKeyCollision(ReferenceSnapshotRefused):
    """Two keys of one reference snapshot differ only by trailing spaces, which SQL Server compares
    as equal (the ``state`` comment in ``store/sqlserver.py``'s ``_SCHEMA`` says why), so its
    ``pk_reference`` would raise a duplicate mid-transaction. Refused on every backend."""


def refuse_unstorable_reference_keys(name: str, rows: Mapping[str, Any]) -> None:
    """Raise :class:`ReferenceSnapshotRefused` for a key holding U+0000, which Postgres text cannot
    store, or a surrogate code point (U+D800..U+DFFF), which no backend stores, and
    :class:`ReferenceKeyCollision` for two keys equal once trailing U+0020 is stripped.

    One pass. Only a key ending in a space can pad onto another, so only those are stripped and
    held: usually none. An ASCII key, the usual MRN-style one, skips the surrogate scan."""
    padded: dict[str, int] = {}  # stripped form of a space-ending key -> its ordinal
    for ordinal, key in enumerate(rows):
        if "\x00" in key:
            raise ReferenceSnapshotRefused(
                f"reference set {name!r}: key #{ordinal} contains U+0000 (NUL), which Postgres"
                " text cannot store; refusing the snapshot; at the source, strip the NUL from that"
                " key or remove the key, and keep only one of any two keys left equal (key value"
                " withheld: reference keys may be PHI)"
            )
        if not key.isascii() and has_lone_surrogate(key):
            raise ReferenceSnapshotRefused(
                f"reference set {name!r}: key #{ordinal} contains a surrogate code point"
                " (U+D800..U+DFFF), which no backend stores; refusing the snapshot; at the"
                " source, write a surrogate pair as its one character, strip a lone surrogate from"
                " that key or remove the key, and keep only one of any two keys left equal (key"
                " value withheld: reference keys may be PHI)"
            )
        if not key.endswith(" "):
            continue
        stripped = key.rstrip(" ")
        first = padded.get(stripped)
        if first is None and stripped in rows:
            first = next(i for i, k in enumerate(rows) if k == stripped)
        if first is not None:
            later, first = max(ordinal, first), min(ordinal, first)
            # No digest: an MRN-shaped key is guessable from a short unsalted hash.
            raise ReferenceKeyCollision(
                f"reference set {name!r}: keys #{first} and #{later} differ only by trailing"
                " spaces, which SQL Server compares as equal; refusing the snapshot; at the source,"
                " remove one of the two and strip the trailing spaces from the one kept (key values"
                " withheld: reference keys may be PHI)"
            )
        padded[stripped] = ordinal
