# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""``replay`` counts an ``inflight`` sibling as stuck and locks before it counts (BACKLOG #5730).

SQLite runs for real. Postgres and SQL Server run against recording fakes, so these tests pin the
statements each one sends, their order, and how SQL Server counts. Nothing here drives a concurrent
delivery against a real Postgres or SQL Server, so the race on those two is argued, not measured.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock

import pytest

from messagefoundry.store import MessageStatus, MessageStore, OutboxStatus
from messagefoundry.store import sqlserver as sqlserver_mod
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from tests._store_audit import no_operator_audit


@pytest.fixture
async def store(tmp_path: Any) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "replay.db")
    yield s
    await s.close()


async def _set_status(store: MessageStore, row_id: str, status: OutboxStatus) -> None:
    await store._db.execute("UPDATE queue SET status=? WHERE id=?", (status.value, row_id))
    await store._db.commit()


async def test_sqlite_inflight_sibling_keeps_the_delivered_leg_delivered(
    store: MessageStore,
) -> None:
    mid = await store.enqueue_message(
        channel_id="c", raw="a", deliveries=[("d1", "p"), ("d2", "q")], now=1.0
    )
    rows = {r["destination_name"]: r["id"] for r in await store.outbox_for(mid)}
    await _set_status(store, rows["d1"], OutboxStatus.DONE)
    await _set_status(store, rows["d2"], OutboxStatus.INFLIGHT)
    before = (await store.get_message(mid) or {})["status"]

    assert await store.replay(mid, now=2.0, audit=no_operator_audit) == 0
    after = {r["destination_name"]: r["status"] for r in await store.outbox_for(mid)}
    assert after == {"d1": OutboxStatus.DONE.value, "d2": OutboxStatus.INFLIGHT.value}
    assert (await store.get_message(mid) or {})["status"] == before


async def test_sqlite_inflight_sibling_still_recovers_a_dead_one(store: MessageStore) -> None:
    mid = await store.enqueue_message(
        channel_id="c", raw="a", deliveries=[("d1", "p"), ("d2", "q")], now=1.0
    )
    rows = {r["destination_name"]: r["id"] for r in await store.outbox_for(mid)}
    await _set_status(store, rows["d1"], OutboxStatus.DEAD)
    await _set_status(store, rows["d2"], OutboxStatus.INFLIGHT)

    assert await store.replay(mid, now=2.0, audit=no_operator_audit) == 1
    after = {r["destination_name"]: r["status"] for r in await store.outbox_for(mid)}
    assert after == {"d1": OutboxStatus.PENDING.value, "d2": OutboxStatus.INFLIGHT.value}
    assert (await store.get_message(mid) or {})["status"] == MessageStatus.ROUTED.value


def _postgres_fake(
    stuck: int, requeued: int, *, inflight_seen: bool = False
) -> tuple[PostgresStore, Any, list[str], list[Any]]:
    """``stuck`` is what the count after the finalize lock reads; ``inflight_seen`` is what the
    unlocked inflight read before it finds."""
    calls: list[str] = []
    isolation: list[Any] = []
    conn = AsyncMock()

    async def fetch(sql: str, *args: Any) -> list[Any]:
        calls.append(sql)
        # The locking read takes only the rows recover re-queues (PR 3461 hold, item 2).
        assert args[1] == [OutboxStatus.DEAD.value, OutboxStatus.PENDING.value]
        return [{"id": "q1"}] if stuck and not inflight_seen else []

    async def fetchrow(sql: str, *args: Any) -> Any:
        calls.append(sql)
        if "COUNT(*)" in sql:
            assert OutboxStatus.INFLIGHT.value in args[1]
            return {"n": stuck}
        if "status=$2 LIMIT 1" in sql and args[1] == OutboxStatus.INFLIGHT.value:
            return {"?column?": 1} if inflight_seen else None
        return None

    async def execute(sql: str, *_args: Any) -> str:
        calls.append(sql)
        return f"UPDATE {requeued}" if sql.startswith("UPDATE queue") else "UPDATE 1"

    conn.fetch.side_effect = fetch
    conn.fetchrow.side_effect = fetchrow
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
    pg._event = AsyncMock()  # type: ignore[method-assign]
    pg._lock_finalize_batch = lock  # type: ignore[method-assign,assignment]
    pg._append_operator_audit = AsyncMock()  # type: ignore[method-assign]
    return pg, conn, calls, isolation


async def test_postgres_locks_rows_then_finalize_before_it_counts() -> None:
    pg, _conn, calls, isolation = _postgres_fake(stuck=1, requeued=1)
    assert await pg.replay("m1", now=5.0, audit=no_operator_audit) == 1
    assert isolation == ["read_committed"]
    # The stuck rows, a pending one included, so the UPDATE never waits on a row under the finalize
    # lock, and no done row, which the purge locks after the message row (PR 3461 hold, item A).
    assert calls[0] == (
        "SELECT id FROM queue WHERE message_id=$1 AND status = ANY($2::text[])"
        " ORDER BY seq FOR UPDATE"
    )
    assert calls[1] == "finalize-lock ['m1']"
    assert "COUNT(*)" in calls[2]
    status_writes = [c for c in calls if c.startswith("UPDATE messages SET status")]
    assert len(status_writes) == 1
    assert calls.index(status_writes[0]) > 1


async def test_postgres_with_nothing_stuck_locks_no_done_row_before_the_finalize_lock() -> None:
    """PR 3461 hold, items 1 and 2: re-send locks the message row ``FOR NO KEY UPDATE`` after the
    finalize lock and before the done rows, the purge's order, and no done row is locked first."""
    pg, _conn, calls, _isolation = _postgres_fake(stuck=0, requeued=1)
    assert await pg.replay("m1", now=5.0, audit=no_operator_audit) == 1
    assert "status = ANY" in calls[0]
    assert calls[1] == "SELECT 1 FROM queue WHERE message_id=$1 AND status=$2 LIMIT 1"
    assert calls[2] == "finalize-lock ['m1']"
    assert "COUNT(*)" in calls[3]
    assert calls[4] == "SELECT 1 FROM messages WHERE id=$1 FOR NO KEY UPDATE"
    assert calls[5].startswith("DELETE FROM delivered_keys")
    assert sum("FOR UPDATE" in c for c in calls) == 1


async def test_postgres_inflight_seen_before_the_finalize_lock_keeps_recover_mode() -> None:
    """An inflight row the unlocked read saw keeps recover mode though the count after the
    finalize lock reads 0, so its done sibling is not re-sent (PR 3461 hold, item 2)."""
    pg, _conn, calls, _isolation = _postgres_fake(stuck=0, requeued=0, inflight_seen=True)
    assert await pg.replay("m1", now=5.0, audit=no_operator_audit) == 0
    assert not any(c.startswith("DELETE FROM delivered_keys") for c in calls)
    assert not any("FROM messages WHERE id=$1 FOR" in c for c in calls)
    pg._event.assert_not_awaited()  # type: ignore[attr-defined]


async def test_postgres_inflight_only_message_resends_nothing() -> None:
    pg, _conn, calls, _isolation = _postgres_fake(stuck=1, requeued=0, inflight_seen=True)
    assert await pg.replay("m1", now=5.0, audit=no_operator_audit) == 0
    assert calls[1] == "SELECT 1 FROM queue WHERE message_id=$1 AND status=$2 LIMIT 1"
    assert not any(c.startswith("DELETE FROM delivered_keys") for c in calls)
    assert not any(c.startswith("UPDATE messages") for c in calls)
    pg._event.assert_not_awaited()  # type: ignore[attr-defined]


class _SqlServerCursor:
    """Answers each statement replay sends; the UPDATE's OUTPUT rowset is ``output``, and its
    ``rowcount`` is the -1 ``SET NOCOUNT ON`` gives."""

    def __init__(self, calls: list[str], *, stuck: int, output: list[tuple[str]]) -> None:
        self.calls = calls
        self.stuck = stuck
        self.output = output
        self.rowcount = -1
        self._last = ""

    async def execute(self, sql: str, _params: Any = ()) -> None:
        self.calls.append(sql if "UPDLOCK" not in sql else f"lock {_params[0]}")
        self._last = sql

    async def fetchall(self) -> list[Any]:
        if self._last.startswith("SELECT id, seq FROM queue"):
            return [("q2", 2), ("q1", 1)]
        if self._last.startswith("UPDATE queue"):
            return self.output
        return []

    async def fetchone(self) -> Any:
        return (self.stuck,) if "COUNT(*)" in self._last else None


def _sqlserver_fake(*, stuck: int, output: list[tuple[str]]) -> tuple[SqlServerStore, list[str]]:
    calls: list[str] = []
    cur = _SqlServerCursor(calls, stuck=stuck, output=output)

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
    ms._event = AsyncMock()  # type: ignore[method-assign]
    ms._lock_finalize_batch = lock  # type: ignore[method-assign,assignment]
    ms._append_operator_audit = AsyncMock()  # type: ignore[method-assign]
    return ms, calls


async def test_sqlserver_minus_one_rowcount_is_not_a_replay() -> None:
    ms, calls = _sqlserver_fake(stuck=1, output=[])
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 0
    assert not any(c.startswith("UPDATE messages") for c in calls)
    ms._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]


async def test_sqlserver_locks_rows_in_seq_order_then_finalize_before_it_counts() -> None:
    ms, calls = _sqlserver_fake(stuck=1, output=[("q1",)])
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 1
    assert calls[2:5] == ["lock q1", "lock q2", "finalize-lock ['m1']"]
    assert "COUNT(*)" in calls[5] and "IN (?, ?, ?)" in calls[5]
    update = next(c for c in calls if c.startswith("UPDATE queue"))
    assert " OUTPUT inserted.id WHERE " in update
    assert any(c.startswith("UPDATE messages SET status") for c in calls)


class _Deadlock(Exception):
    """Stands in for the pyodbc error SQL Server raises on its deadlock victim."""

    def __init__(self) -> None:
        super().__init__("40001", "[40001] Transaction was deadlocked (1205) (SQLExecDirectW)")


class _Conn:
    """A pooled connection whose rollback is recorded."""

    def __init__(self, calls: list[str]) -> None:
        self.calls = calls
        self.closed = False

    async def rollback(self) -> None:
        self.calls.append("rollback")


def _sqlserver_retry_fake(*, deadlocks: int) -> tuple[SqlServerStore, list[str]]:
    """The fake above, with a 1205 on the finalize applock for the first ``deadlocks`` attempts."""
    ms, calls = _sqlserver_fake(stuck=1, output=[("q1",)])
    conn = _Conn(calls)
    lost = 0

    @asynccontextmanager
    async def acquire() -> AsyncIterator[Any]:
        calls.append("acquire")
        yield conn

    async def lock(_cur: Any, ids: Any) -> None:
        nonlocal lost
        calls.append(f"finalize-lock {sorted(ids)}")
        if lost < deadlocks:
            lost += 1
            raise _Deadlock()

    async def commit(_conn: Any) -> None:
        calls.append("commit")

    ms._acquire = acquire  # type: ignore[method-assign]
    ms._lock_finalize_batch = lock  # type: ignore[method-assign,assignment]
    ms._commit = commit  # type: ignore[method-assign,assignment]

    async def rollback_or_discard(c: Any) -> None:
        await c.rollback()

    ms._rollback_or_discard = rollback_or_discard  # type: ignore[method-assign,assignment]
    return ms, calls


@pytest.fixture
def no_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sqlserver_mod, "_REPLAY_DEADLOCK_BACKOFF", 0.0, raising=False)


async def test_sqlserver_replay_runs_at_low_deadlock_priority_and_restores_it() -> None:
    ms, calls = _sqlserver_retry_fake(deadlocks=0)
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 1
    assert calls[1] == "SET DEADLOCK_PRIORITY LOW"
    # Put back after the last statement and before the commit, so the pooled session keeps NORMAL.
    assert calls[-2:] == ["SET DEADLOCK_PRIORITY NORMAL", "commit"]


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_replay_lost_deadlock_is_retried_and_returns_the_rerun() -> None:
    ms, calls = _sqlserver_retry_fake(deadlocks=1)
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 1
    assert calls.count("acquire") == 2
    first = calls[: calls.index("acquire", 1)]
    # The lost attempt rolled back, then put the priority back on its own connection.
    assert first[-2:] == ["rollback", "SET DEADLOCK_PRIORITY NORMAL"]
    assert "commit" not in first
    assert calls.count("commit") == 1
    assert ms._append_operator_audit.await_count == 1  # type: ignore[attr-defined]


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_replay_raises_once_its_deadlock_retries_run_out() -> None:
    attempts = sqlserver_mod._REPLAY_DEADLOCK_ATTEMPTS
    ms, calls = _sqlserver_retry_fake(deadlocks=attempts)
    with pytest.raises(_Deadlock):
        await ms.replay("m1", now=5.0, audit=no_operator_audit)
    assert calls.count("acquire") == attempts
    assert "commit" not in calls
    assert calls[-2:] == ["rollback", "SET DEADLOCK_PRIORITY NORMAL"]


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_replay_raises_another_error_without_a_retry() -> None:
    ms, calls = _sqlserver_retry_fake(deadlocks=0)

    async def refused(_cur: Any, _ids: Any) -> None:
        raise RuntimeError("08S01 communication link failure")

    ms._lock_finalize_batch = refused  # type: ignore[method-assign,assignment]
    with pytest.raises(RuntimeError, match="08S01"):
        await ms.replay("m1", now=5.0, audit=no_operator_audit)
    assert calls.count("acquire") == 1
    assert calls[-2:] == ["rollback", "SET DEADLOCK_PRIORITY NORMAL"]


class _LosesTheRecoverWrite(_SqlServerCursor):
    """Attempt 1 counts a stuck row and loses a deadlock on its UPDATE; by attempt 2 the worker
    has delivered that row, so nothing is stuck."""

    def __init__(self, calls: list[str]) -> None:
        super().__init__(calls, stuck=1, output=[("q1",)])
        self.updates = 0

    async def execute(self, sql: str, _params: Any = ()) -> None:
        await super().execute(sql, _params)
        if sql.startswith("UPDATE queue"):
            self.updates += 1
            if self.updates == 1:
                self.stuck = 0
                raise _Deadlock()


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_retry_after_a_recover_decision_never_resends() -> None:
    """PR 3461 hold, item B. A single call on main never switches modes, so once an attempt has
    chosen recover, a re-run that finds nothing stuck changes nothing and returns 0; ``audit`` is
    called with 0, and the replay route's builder then writes no row. At 7daf25e5715 it re-sent:
    it deleted the delivered keys and re-queued the done rows."""
    ms, calls = _sqlserver_retry_fake(deadlocks=0)
    cur = _LosesTheRecoverWrite(calls)

    @asynccontextmanager
    async def cursor(_conn: Any) -> AsyncIterator[Any]:
        yield cur

    ms._cursor = cursor  # type: ignore[method-assign,assignment]
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 0
    assert calls.count("acquire") == 2
    second = calls[calls.index("acquire", 1) :]
    assert not any(c.startswith(("DELETE FROM delivered_keys", "UPDATE queue")) for c in second)
    assert not any(c.startswith("UPDATE messages") for c in calls)
    ms._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_count == 1  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]
    assert calls[-1] == "commit"


class _LosesTheResendWrite(_SqlServerCursor):
    """Attempt 1 finds nothing stuck and loses a deadlock on its re-send UPDATE; by attempt 2 a
    resend has committed a new pending row for the message."""

    def __init__(self, calls: list[str]) -> None:
        super().__init__(calls, stuck=0, output=[("q1",)])
        self.updates = 0

    async def execute(self, sql: str, _params: Any = ()) -> None:
        await super().execute(sql, _params)
        if sql.startswith("UPDATE queue"):
            self.updates += 1
            if self.updates == 1:
                self.stuck = 1
                raise _Deadlock()


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_retry_after_a_resend_decision_never_recovers() -> None:
    """The reverse of the test above: a re-run of a re-send that finds a stuck row does not
    recover it in place of the re-send the operator asked for; it changes nothing."""
    ms, calls = _sqlserver_retry_fake(deadlocks=0)
    cur = _LosesTheResendWrite(calls)

    @asynccontextmanager
    async def cursor(_conn: Any) -> AsyncIterator[Any]:
        yield cur

    ms._cursor = cursor  # type: ignore[method-assign,assignment]
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 0
    second = calls[calls.index("acquire", 1) :]
    assert not any(c.startswith(("DELETE FROM delivered_keys", "UPDATE queue")) for c in second)
    ms._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]


class _StuckThenClearAgain(_SqlServerCursor):
    """Attempt 1 finds nothing stuck and loses its re-send UPDATE; attempt 2 counts a stuck row;
    attempt 3 finds nothing stuck again."""

    def __init__(self, calls: list[str]) -> None:
        super().__init__(calls, stuck=0, output=[("q1",)])
        self.counts = 0
        self.updates = 0

    async def execute(self, sql: str, _params: Any = ()) -> None:
        if "COUNT(*)" in sql:
            self.counts += 1
            self.stuck = 1 if self.counts == 2 else 0
        await super().execute(sql, _params)
        if sql.startswith("UPDATE queue"):
            self.updates += 1
            if self.updates == 1:
                raise _Deadlock()


@pytest.mark.usefixtures("no_backoff")
async def test_sqlserver_third_attempt_never_resends_after_an_attempt_counted_a_stuck_row() -> None:
    """PR 3461 hold, item 3. Attempt 1 chose re-send and lost a deadlock; attempt 2 counted a
    stuck row, changed nothing, and lost a deadlock on its commit; attempt 3 found nothing stuck.
    At 1b5530e3ff4 attempt 3 kept attempt 1's re-send and re-sent. Once any attempt counted a
    stuck row, none re-sends: attempt 3 changes nothing and returns 0."""
    ms, calls = _sqlserver_retry_fake(deadlocks=0)
    cur = _StuckThenClearAgain(calls)

    @asynccontextmanager
    async def cursor(_conn: Any) -> AsyncIterator[Any]:
        yield cur

    commits = 0

    async def commit(_conn: Any) -> None:
        nonlocal commits
        commits += 1
        calls.append("commit")
        if commits == 1:  # attempt 2's: attempt 1 lost before it reached its commit
            raise _Deadlock()

    ms._cursor = cursor  # type: ignore[method-assign,assignment]
    ms._commit = commit  # type: ignore[method-assign,assignment]
    assert await ms.replay("m1", now=5.0, audit=no_operator_audit) == 0
    assert calls.count("acquire") == 3
    third = calls[calls.index("acquire", calls.index("acquire", 1) + 1) :]
    assert not any(c.startswith(("DELETE FROM delivered_keys", "UPDATE queue")) for c in third)
    assert cur.updates == 1
    ms._event.assert_not_awaited()  # type: ignore[attr-defined]
    assert ms._append_operator_audit.await_args.args[3] == 0  # type: ignore[attr-defined]
    assert calls[-1] == "commit"


def test_an_applock_deadlock_victim_reads_as_a_lost_deadlock() -> None:
    with pytest.raises(RuntimeError) as lost:
        sqlserver_mod._applock_result((-3,), "mefor:finalize:m1")
    assert sqlserver_mod._is_deadlock_victim(lost.value)
    with pytest.raises(RuntimeError) as cancelled:
        sqlserver_mod._applock_result((-2,), "mefor:finalize:m1")
    assert not sqlserver_mod._is_deadlock_victim(cancelled.value)
