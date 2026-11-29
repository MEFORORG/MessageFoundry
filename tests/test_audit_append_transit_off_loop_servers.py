# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5737: the Postgres and SQL Server audit append makes its Transit MAC off the loop.

Under ``vault_transit`` the MAC of each appended ``audit_log`` row is a Transit ``generate_hmac``
round trip. Before BACKLOG #3929 (engine PR 3156) both server stores' ``_append_audit_row`` called
it on the event loop while holding the audit lock and the cross-shard audit lock, so every audited
write would have held the loop for that round trip. These tests pin the shipped fix on both: the
MAC runs on a row-seal Transit pool thread while the loop keeps ticking, and it still runs after
the chain lock is taken and the head is read, and before the row is inserted, so the lock still
covers the whole read-seal-insert.

Offline: a real :class:`TransitCipher` over a fake Transit client, with the database faked. The
SQLite store's append is covered in ``tests/test_store_transit_off_loop.py``.
"""

from __future__ import annotations

from typing import Any

import pytest

from messagefoundry.store import postgres, sqlserver
from tests.test_asvs_transit_audit_mac_server_backends import _bare
from tests.test_store_transit_off_loop_servers import _SEAL_THREADS, _measure, _transit


class _SqlServerCursor:
    """The cursor ``SqlServerStore._append_audit_row`` is handed: an empty chain, then the insert."""

    def __init__(self, events: list[str]) -> None:
        self._events = events
        self._last = ""

    async def execute(self, sql: str, params: Any = None) -> None:
        self._last = sql
        self._events.append("head" if sql.startswith("SELECT TOP (1) seq") else "insert")

    async def fetchone(self) -> tuple[Any, ...] | None:
        return None if self._last.startswith("SELECT") else (7,)


class _PostgresConn:
    """The connection ``PostgresStore._append_audit_row`` is handed: an empty chain, then the insert."""

    def __init__(self, events: list[str]) -> None:
        self._events = events

    async def fetchrow(self, sql: str, *args: Any) -> None:
        self._events.append("head")
        return None

    async def fetchval(self, sql: str, *args: Any) -> int:
        self._events.append("insert")
        return 7


@pytest.mark.parametrize("backend", ["sqlserver", "postgres"])
async def test_the_append_mac_runs_off_the_loop_under_the_chain_lock(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    transit, cipher = _transit()
    store = _bare(backend, mac_fn=cipher.audit_mac_fn())
    events: list[str] = []
    real_hmac = transit.generate_hmac

    def generate_hmac(**kw: Any) -> dict[str, Any]:
        events.append("mac")
        return real_hmac(**kw)

    monkeypatch.setattr(transit, "generate_hmac", generate_hmac)
    handle: Any
    if backend == "sqlserver":

        async def applock(cur: Any, resource: str, **_: Any) -> None:
            assert resource == sqlserver._AUDIT_APPEND_LOCK
            events.append("lock")

        store._applock = applock
        handle = _SqlServerCursor(events)
    else:

        async def advisory_lock(conn: Any, klass: Any, key: Any) -> None:
            assert (klass, key) == (postgres._LOCK_CLASS_AUDIT, postgres._AUDIT_LOCK)
            events.append("lock")

        store._advisory_lock = advisory_lock
        handle = _PostgresConn(events)

    appended = await _measure(
        transit,
        lambda: store._append_audit_row(
            handle,
            "synthetic.action",
            actor="u",
            channel_id=None,
            detail=None,
            client=None,
            now=1.0,
        ),
        on=(_SEAL_THREADS,),
    )

    assert appended.seq == 1 and appended.row_id == 7
    assert appended.row_hash.startswith("vault:")
    # The lock is taken before the head is read and the MAC is made, and the insert comes last.
    assert events == ["lock", "head", "mac", "insert"]
