# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The audit exclusion matches exactly, on every backend (BACKLOG #6496).

A row whose action or detail differs from an excluded one only in case, or only in trailing spaces,
must stay visible: the exclusion is an audit-visibility control, and it may hide only what it names.
SQLite runs this body in ``tests/test_audit_exclusion.py``; the Postgres and SQL Server suites run
the same body against their servers.
"""

from __future__ import annotations

from typing import Any

from messagefoundry.store.audit_exclusion import AuditExclusion

_LOCKED = '{"reason": "locked"}'

EXACT_EXCLUSION = AuditExclusion(
    actions=frozenset({"auth.account_locked"}),
    rows=frozenset({("auth.mfa_failed", _LOCKED)}),
)

#: The rows the exclusion names exactly, which it must hide.
HIDDEN: tuple[tuple[str, str | None], ...] = (
    ("auth.account_locked", None),
    ("auth.account_locked", '{"provider": "local"}'),
    ("auth.mfa_failed", _LOCKED),
)

#: Each differs from a hidden row only in case or in trailing spaces, so each must stay visible.
SHOWN: tuple[tuple[str, str | None], ...] = (
    ("AUTH.ACCOUNT_LOCKED", None),
    ("auth.account_locked ", None),
    ("Auth.Mfa_Failed", _LOCKED),
    ("auth.mfa_failed ", _LOCKED),
    ("auth.mfa_failed", '{"REASON": "LOCKED"}'),
    ("auth.mfa_failed", _LOCKED + " "),
    ("auth.mfa_failed", None),
)


async def check_exclusion_is_exact(store: Any, tag: str) -> None:
    """``list_audit`` and ``count_audit`` hide exactly :data:`HIDDEN` and keep every :data:`SHOWN`."""
    who = f"x6496-{tag}"
    for action, detail in HIDDEN + SHOWN:
        await store.record_audit(action, actor=who, detail=detail)
    rows = await store.list_audit(actor=who, exclude=EXACT_EXCLUSION, limit=50)
    assert sorted(((r["action"], r["detail"]) for r in rows), key=repr) == sorted(SHOWN, key=repr)
    assert await store.count_audit(actor=who, exclude=EXACT_EXCLUSION, limit=None) == len(SHOWN)
    assert await store.count_audit(actor=who, limit=None) == len(HIDDEN) + len(SHOWN)
