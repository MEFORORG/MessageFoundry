# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Rows an audit read leaves out, applied inside the store query (BACKLOG #1131).

The store only knows HOW to leave rows out. WHICH rows, and for whom, is decided in
:mod:`messagefoundry.auth.audit_visibility`, so the store stays free of any permission logic.

**The exclusion runs in SQL, before ``LIMIT``, on purpose.** Filtered after the fetch, a page asked
for N rows would come back short by exactly the number of hidden rows in it, and that shortfall is
itself the signal the exclusion exists to remove.

**Every comparison is exact, on every backend (BACKLOG #6496).** A plain ``=`` or ``IN`` compares
under the column's collation, and on SQL Server it also pads trailing spaces before comparing,
under every collation, binary ones included. There ``audit_log.action`` is already binary, so an
action could differ only in trailing spaces; ``detail`` takes the database default collation,
case-insensitive on a default install, so a detail could differ in case as well. Either would have
hidden a row the exclusion does not name. Each backend's predicate therefore pins a binary
collation, and on SQL Server appends one sentinel character to both sides, so a trailing space is
no longer the last character and counts. An exact match hides a subset of what a collation match
hides, so this can only show rows the looser predicate would have hidden, never hide one it would
have shown.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final

from messagefoundry.config.settings import StoreBackend

__all__ = ["AuditExclusion"]

#: Per backend, the ``(column, value)`` format strings of an exact comparison: under them, ``=`` and
#: ``IN`` compare binary, case- and trailing-space-exactly. ``{}`` takes a code-fixed column
#: expression on the left and a placeholder on the right, never a value. A mapping rather than
#: branches, so a backend missing here fails loudly instead of falling through to another's spelling.
_EXACT: Final[Mapping[StoreBackend, tuple[str, str]]] = MappingProxyType(
    {
        # BINARY is SQLite's default, but a column declared NOCASE or RTRIM would override it; the
        # explicit COLLATE on the left operand wins over any column collation.
        StoreBackend.SQLITE: ("{} COLLATE BINARY", "{}"),
        # The schema declares no column collation, so this pin is defensive: under "C", always
        # present and deterministic, equality stays bytewise even if a column were later declared
        # with a nondeterministic (case-insensitive) collation.
        StoreBackend.POSTGRES: ('{} COLLATE "C"', "{}"),
        # The module docstring says why the sentinel. The value is cast to NVARCHAR(MAX), as the
        # document-strip compare-and-swap does, because a long string may bind as ntext, which
        # supports neither + nor =.
        StoreBackend.SQLSERVER: (
            "({} + N'|') COLLATE Latin1_General_100_BIN2",
            "(CAST({} AS NVARCHAR(MAX)) + N'|')",
        ),
    }
)


@dataclass(frozen=True)
class AuditExclusion:
    """``actions`` hides every row with one of those actions. ``rows`` hides a row only when both its
    action and its detail match one ``(action, detail)`` pair exactly: at least the lock refusals of
    the factor legs share an action with ordinary failures, and differ only in detail."""

    actions: frozenset[str] = frozenset()
    rows: frozenset[tuple[str, str]] = frozenset()

    def __post_init__(self) -> None:
        # Refusing at construction keeps a malformed exclusion from reaching any query. An empty or
        # whitespace-only action or detail names nothing a caller could have meant to hide, so it
        # can only be a mistake. A refused construction never hides a row.
        if any(not action.strip() for action in self.actions):
            raise ValueError("an excluded action must be non-empty")
        for action, detail in self.rows:
            if not action.strip():
                raise ValueError("an excluded (action, detail) pair needs a non-empty action")
            # An empty detail would also match every NULL-detail row of that action (see
            # ``clauses``).
            if not detail.strip():
                raise ValueError("an excluded (action, detail) pair needs a non-empty detail")
            # A pair under an action ``actions`` already hides whole says nothing more, and reads as
            # if only that detail were hidden; refuse it so the constant states what it does.
            if action in self.actions:
                raise ValueError(
                    "an excluded (action, detail) pair is redundant: its action is excluded whole"
                )

    def clauses(self, bind: Callable[[str], str], *, dialect: StoreBackend) -> list[str]:
        """The WHERE clauses, to be ANDed. ``bind`` records one value as a query parameter and
        returns its placeholder, so no value is ever formatted into the SQL text. ``dialect`` is the
        calling backend's, and decides how the exact comparison is spelled. Sorted, so the SQL and its
        parameter order are the same on every call."""
        column, value = _EXACT[dialect]
        action_col = column.format("action")
        detail_col = column.format("COALESCE(detail, '')")
        out: list[str] = []
        if self.actions:
            marks = ", ".join(value.format(bind(a)) for a in sorted(self.actions))
            out.append(f"{action_col} NOT IN ({marks})")
        for action, detail in sorted(self.rows):
            # COALESCE, because ``detail = ?`` on a NULL detail is NULL and NOT NULL is NULL, which
            # WHERE reads as false: without it every NULL-detail row of that action would vanish.
            action_mark = value.format(bind(action))
            detail_mark = value.format(bind(detail))
            out.append(f"NOT ({action_col} = {action_mark} AND {detail_col} = {detail_mark})")
        return out
