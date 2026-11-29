# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5739: a body purge on Postgres and SQL Server reads its eligible set once.

Under READ COMMITTED (Postgres) or RCSI (SQL Server) each statement takes its own snapshot. When the
body blank, the child blanks and the attachment release each re-read eligibility, a delivery or
replay committed between two of them could blank a message's outbound payloads, replies and event
details while the counted body blank had read it as in flight, or collect the attachment of a
message whose body and done payloads were kept. Postgres now blanks in one statement of
data-modifying CTEs over one ``elig``, and the release covers only the messages that statement
read. SQL Server already materialized ``#eligible``, and its release now reads only that table.

The fakes prove the statement shape and what is bound, nothing about real snapshots or locks; the
behaviour runs on the gated live Postgres and SQL Server legs (``tests/test_postgres_store.py``,
``tests/test_sqlserver_store.py``), which skip without a server.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from messagefoundry.config.settings import StoreSettings
from messagefoundry.store.crypto import IdentityCipher
from messagefoundry.store.postgres import PostgresStore
from tests.test_adr0157_sqlserver_fence_offline import _Conn, _store

#: The eligibility read's own text, on both backends.
_ELIGIBLE = "FROM messages m WHERE m.received_at <"


class _PgConn:
    def __init__(self, *, purged: int, holders: list[str]) -> None:
        self.purged = purged
        self.holders = holders
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.timeouts: list[Any] = []

    @asynccontextmanager
    async def transaction(self, **_kw: Any) -> AsyncIterator[None]:
        yield

    async def fetchrow(self, sql: str, *args: Any, **kw: Any) -> dict[str, Any]:
        self.timeouts.append(kw.get("timeout"))
        self.calls.append((sql, args))
        return {"purged": self.purged, "holders": list(self.holders)}

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        self.calls.append((sql, args))
        return (
            [{"attachment_id": "att-1"}] if sql.startswith("DELETE FROM message_attachment") else []
        )

    async def execute(self, sql: str, *args: Any) -> str:
        self.calls.append((sql, args))
        return "UPDATE 0"


def _pg(conn: _PgConn, *, command_timeout: int = 30) -> tuple[PostgresStore, list[tuple[str, int]]]:
    store = object.__new__(PostgresStore)
    store._cipher = IdentityCipher()
    store._settings = StoreSettings(command_timeout=command_timeout)
    decrefs: list[tuple[str, int]] = []

    @asynccontextmanager
    async def acquire(**_kw: Any) -> AsyncIterator[_PgConn]:
        yield conn

    async def decref(_c: Any, ref: str, n: int) -> None:
        decrefs.append((ref, n))

    store._timed_acquire = acquire  # type: ignore[method-assign]
    store._decref_attachment = decref  # type: ignore[method-assign,assignment]
    return store, decrefs


async def test_postgres_blanks_everything_from_one_eligibility_read() -> None:
    conn = _PgConn(purged=2, holders=["m-1"])
    store, decrefs = _pg(conn)

    assert await store.purge_message_bodies(older_than=100.0, now=200.0) == 2

    reads = [s for s, _a in conn.calls if _ELIGIBLE in s]
    assert len(reads) == 1, reads  # before the fix, every one of four statements re-read it
    (blank,) = reads
    assert blank.startswith("WITH elig AS MATERIALIZED (")
    for target in ("UPDATE messages", "UPDATE queue", "UPDATE response", "UPDATE message_events"):
        assert target in blank, target
    # The release covers only the messages that statement read, and re-checks the live holders.
    (release,) = [(s, a) for s, a in conn.calls if s.startswith("DELETE FROM message_attachment")]
    assert "message_id = ANY($1::text[]) AND NOT EXISTS" in release[0]
    assert release[1][0] == ["m-1"]
    assert decrefs == [("att-1", 1)]


async def test_postgres_with_no_holder_releases_nothing() -> None:
    conn = _PgConn(purged=0, holders=[])
    store, decrefs = _pg(conn)

    assert await store.purge_message_bodies(older_than=100.0, now=200.0) == 0

    assert [s for s, _a in conn.calls if s.startswith("DELETE")] == [] and decrefs == []


async def test_postgres_per_connection_cutoffs_bind_once() -> None:
    """The per-connection CASE leads the binds; the blank's own binds follow it in order."""
    conn = _PgConn(purged=1, holders=[])
    store, _decrefs = _pg(conn)

    await store.purge_message_bodies(older_than=100.0, connection_cutoffs={"IB_A": 50.0})

    ((sql, args),) = conn.calls
    assert sql.count("CASE m.channel_id") == 1
    assert args[-4:] == ("outbound", ["done", "cancelled"], "response", "dead")


class _MsCursor:
    """Records each statement. ``rowcount`` is -1, as under a session-wide ``SET NOCOUNT ON``, so
    only the OUTPUT rows, counted into ``#purged``, can count the purge. The count read answers 3
    only when the UPDATE before it wrote its OUTPUT into ``#purged``."""

    rowcount = -1

    def __init__(self) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self._last = ""

    async def execute(self, sql: str, params: Any = ()) -> None:
        self.calls.append((sql, tuple(params)))
        self._last = sql

    async def fetchone(self) -> Any:
        if self._last == "SELECT COUNT(*) FROM #purged" and any(
            "OUTPUT inserted.id INTO #purged" in s for s, _p in self.calls
        ):
            return (3,)
        return None

    async def fetchall(self) -> list[Any]:
        if self._last.startswith("DELETE FROM message_attachment"):
            return [("att-1",)]
        return []

    async def close(self) -> None:
        pass


async def test_sqlserver_releases_only_from_the_eligible_table_and_counts_from_output() -> None:
    cur = _MsCursor()
    store, _released = _store(cur, _Conn(), epoch=None)  # type: ignore[arg-type]
    decrefs: list[tuple[str, int]] = []

    async def decref(_c: Any, ref: str, n: int) -> None:
        decrefs.append((ref, n))

    async def commit(_conn: Any) -> None:
        return None

    store._decref_attachment = decref  # type: ignore[method-assign,assignment]
    store._commit = commit  # type: ignore[method-assign,assignment]

    assert await store.purge_message_bodies(older_than=100.0, now=200.0) == 3

    assert len([s for s, _p in cur.calls if _ELIGIBLE in s]) == 1  # the #eligible INSERT alone
    (release,) = [(s, p) for s, p in cur.calls if s.startswith("DELETE FROM message_attachment")]
    assert "message_id IN (SELECT e.id FROM #eligible e WHERE NOT EXISTS" in release[0]
    assert release[1] == ("pending", "inflight", "dead")
    assert decrefs == [("att-1", 1)]
    assert [s for s, _p in cur.calls if s.startswith("DROP TABLE")] == [
        "DROP TABLE #eligible",
        "DROP TABLE #purged",
    ]


async def test_postgres_the_one_blank_gets_the_four_statements_budget() -> None:
    """Four statements each had a command_timeout (the RESPONSE-token blank and the reply erase were
    already one CTE); the one that replaced them gets their sum, and no limit stays no limit."""
    for configured, expected in ((30, 120), (0, None)):
        conn = _PgConn(purged=0, holders=[])
        store, _decrefs = _pg(conn, command_timeout=configured)
        await store.purge_message_bodies(older_than=100.0)
        assert conn.timeouts == [expected], configured
