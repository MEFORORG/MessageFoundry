# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``replay_dead`` takes its message set from its own write, under the finalize lock (BACKLOG #5731).

SQLite runs for real. Postgres and SQL Server run against recording fakes, so these tests pin the
statements each one sends, their order, and how each counts. Nothing here drives a concurrent writer
against a real Postgres or SQL Server, so the race on those two is argued, not measured.
"""

from __future__ import annotations

import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock

import pytest

from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from tests._store_audit import no_operator_audit


@pytest.fixture
async def store(tmp_path: Any) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "replay_dead.db")
    yield s
    await s.close()


async def test_sqlite_another_process_cannot_change_a_row_between_select_and_update(
    store: MessageStore, tmp_path: Any
) -> None:
    mid = await store.enqueue_message(channel_id="c", raw="a", deliveries=[("d", "p")], now=1.0)
    row_id = (await store.outbox_for(mid))[0]["id"]
    await store.dead_letter_now(row_id, "down", now=2.0)
    assert (await store.get_message(mid) or {})["status"] == MessageStatus.ERROR.value
    refused: list[bool] = []
    real = store._db.execute

    async def execute(sql: str, *args: Any) -> Any:
        if sql.startswith("UPDATE queue SET status=?, attempts=0") and not refused:
            rival = sqlite3.connect(tmp_path / "replay_dead.db", timeout=0)
            try:
                with rival:
                    rival.execute("UPDATE queue SET payload='' WHERE id=?", (row_id,))
                refused.append(False)
            except sqlite3.OperationalError as exc:
                # Only a lock refusal counts: any other failure would prove nothing about the lock.
                assert exc.sqlite_errorcode == sqlite3.SQLITE_BUSY
                refused.append(True)
            finally:
                rival.close()
        return await real(sql, *args)

    store._db.execute = execute  # type: ignore[method-assign,assignment]
    assert await store.replay_dead(now=3.0, audit=no_operator_audit) == 1
    assert refused == [True]
    assert (await store.outbox_for(mid))[0]["status"] == OutboxStatus.PENDING.value
    assert (await store.get_message(mid) or {})["status"] == MessageStatus.ROUTED.value


async def test_sqlite_empty_replay_dead_with_no_audit_row_commits_nothing(
    store: MessageStore,
) -> None:
    before = store.committed_txns
    assert await store.replay_dead(now=1.0, audit=no_operator_audit) == 0
    assert store.committed_txns == before
    assert not store._db.in_transaction


def _postgres_fake(returned: list[str]) -> tuple[PostgresStore, list[str], list[Any]]:
    calls: list[str] = []
    isolation: list[Any] = []
    conn = AsyncMock()

    async def fetch(sql: str, *_args: Any) -> list[Any]:
        calls.append(sql)
        return [{"message_id": m} for m in returned]

    async def execute(sql: str, *_args: Any) -> str:
        calls.append(sql)
        return "UPDATE 1"

    conn.fetch.side_effect = fetch
    conn.execute.side_effect = execute

    @asynccontextmanager
    async def transaction(**kwargs: Any) -> AsyncIterator[None]:
        isolation.append(kwargs.get("isolation"))
        yield

    conn.transaction = transaction

    @asynccontextmanager
    async def acquire() -> AsyncIterator[Any]:
        yield conn

    async def lock(_conn: Any, ids: Any) -> None:
        calls.append(f"finalize-lock {sorted(ids)}")

    pg = PostgresStore.__new__(PostgresStore)
    pg._timed_acquire = acquire  # type: ignore[method-assign,assignment]
    pg._event = AsyncMock(side_effect=lambda *a, **_k: calls.append(f"event {a[1]}"))  # type: ignore[method-assign]
    pg._lock_finalize_batch = lock  # type: ignore[method-assign,assignment]
    pg._append_operator_audit = AsyncMock()  # type: ignore[method-assign]
    return pg, calls, isolation


async def test_postgres_one_locked_write_names_the_messages_then_the_finalize_lock() -> None:
    pg, calls, isolation = _postgres_fake(["m2", "m1", "m2"])
    assert await pg.replay_dead(now=5.0, audit=no_operator_audit) == 3
    assert isolation == ["read_committed"]
    write = calls[0]
    assert write.startswith("WITH picked AS (SELECT id FROM queue WHERE ")
    assert "ORDER BY seq FOR UPDATE)" in write and "RETURNING queue.message_id" in write
    assert not any("SELECT DISTINCT" in c for c in calls)
    # The events before the finalize locks, so no lock is held while a detail is sealed.
    assert calls[1:4] == ["event m1", "event m2", "finalize-lock ['m1', 'm2']"]
    assert [c for c in calls[4:] if c.startswith("UPDATE messages")] == calls[4:]
    assert len(calls) == 6
    assert pg._append_operator_audit.await_args.args[3] == 3  # type: ignore[attr-defined]


async def test_postgres_nothing_requeued_reverts_nothing() -> None:
    pg, calls, _isolation = _postgres_fake([])
    assert await pg.replay_dead(now=5.0, audit=no_operator_audit) == 0
    assert len(calls) == 1
    pg._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert pg._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]


class _SqlServerCursor:
    """The UPDATE's OUTPUT rowset is ``output``; ``rowcount`` is the -1 ``SET NOCOUNT ON`` gives."""

    def __init__(self, calls: list[str], output: list[tuple[str]]) -> None:
        self.calls = calls
        self.output = output
        self.rowcount = -1
        self._last = ""

    async def execute(self, sql: str, _params: Any = ()) -> None:
        self.calls.append(sql)
        self._last = sql

    async def fetchall(self) -> list[Any]:
        if self._last.startswith("SELECT DISTINCT"):
            # What the separate read used to name, so a -1 rowcount after it shows as a replay.
            return [("m1",)]
        return self.output if self._last.startswith("UPDATE queue") else []


def _sqlserver_fake(output: list[tuple[str]]) -> tuple[SqlServerStore, list[str]]:
    calls: list[str] = []
    cur = _SqlServerCursor(calls, output)

    @asynccontextmanager
    async def acquire() -> AsyncIterator[Any]:
        yield object()

    @asynccontextmanager
    async def cursor(_conn: Any) -> AsyncIterator[Any]:
        yield cur

    async def lock(_cur: Any, ids: Any) -> None:
        calls.append(f"finalize-lock {sorted(ids)}")

    ms = SqlServerStore.__new__(SqlServerStore)
    ms._acquire = acquire  # type: ignore[method-assign]
    ms._cursor = cursor  # type: ignore[method-assign,assignment]
    ms._commit = AsyncMock()  # type: ignore[method-assign]
    ms._event = AsyncMock(side_effect=lambda *a, **_k: calls.append(f"event {a[1]}"))  # type: ignore[method-assign]
    ms._lock_finalize_batch = lock  # type: ignore[method-assign,assignment]
    ms._append_operator_audit = AsyncMock()  # type: ignore[method-assign]
    return ms, calls


async def test_sqlserver_output_names_the_messages_then_the_finalize_lock() -> None:
    ms, calls = _sqlserver_fake([("m2",), ("m1",), ("m2",)])
    assert await ms.replay_dead(destination_name="d", now=5.0, audit=no_operator_audit) == 3
    assert calls[0].startswith("UPDATE queue SET status=?")
    assert " OUTPUT inserted.message_id WHERE " in calls[0]
    assert not any("SELECT DISTINCT" in c for c in calls)
    assert calls[1:4] == ["event m1", "event m2", "finalize-lock ['m1', 'm2']"]
    assert [c for c in calls[4:] if c.startswith("UPDATE messages")] == calls[4:]
    assert len(calls) == 6
    assert ms._append_operator_audit.await_args.args[3] == 3  # type: ignore[attr-defined]


async def test_sqlserver_minus_one_rowcount_is_not_a_replay() -> None:
    ms, calls = _sqlserver_fake([])
    assert await ms.replay_dead(now=5.0, audit=no_operator_audit) == 0
    assert len(calls) == 1
    ms._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]
    ms._commit.assert_awaited_once()  # type: ignore[attr-defined]
