# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5724 and #5729 on Postgres and SQL Server, against fake connections.

#5724: ``dead_letter_now``, ``dead_letter_batch`` and ``mark_batch_failed``'s DEAD branch read each
row under a lock (``FOR UPDATE``; ``UPDLOCK, ROWLOCK``) and leave a row already DONE, DEAD or
CANCELLED as it is, as ``mark_failed``'s DEAD branch does (ADR 0157 Amendment C). Without that, a
late worker failure would overwrite a delivered row to DEAD and flip its processed message to ERROR.
The decline happens before the UPDATE, which carries no status term, so on a server backend an empty
result there still means the epoch fence alone (C3).

#5729: the three missing-lane startup sweeps take the row locks first, through their UPDATEs in
``seq`` order, and the finalize locks only after them, for the messages actually changed. Each
UPDATE keeps its status term, so a row settled after the unlocked read is skipped, event and
finalize included.

The fakes prove the statement order and the branch taken, and nothing about real locks. The live
Postgres and SQL Server suites skip without a server, and no test here races two connections, so that
the lock serializes a late dead-letter is read from the code, not measured. The SQLite twins are in
``tests/test_mark_failed_status_term.py``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from messagefoundry.config.models import RetryPolicy
from messagefoundry.store.crypto import IdentityCipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from tests.test_adr0157_sqlserver_fence_offline import _Conn, _Cursor, _store, _updates

_AT_CAP = RetryPolicy(max_attempts=1)
_RETRYING = RetryPolicy(max_attempts=100)  # the fakes report 3 attempts, so this re-pends


def _rows_in_neither_order(status: dict[str, str]) -> list[tuple[int, str]]:
    """``(seq, id)`` pairs, reversed, so neither the id order nor the order returned is seq order."""
    return list(reversed(list(enumerate(status))))


# --- Postgres -------------------------------------------------------------------------------------


class _PgConn:
    """Answers each keyed row read from ``status``, records every statement in order, and reports a
    sweep UPDATE's match from ``misses``."""

    def __init__(self, status: dict[str, str], *, misses: frozenset[str] = frozenset()) -> None:
        self.status = status
        self.misses = misses
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    @asynccontextmanager
    async def transaction(self, **_kw: Any) -> AsyncIterator[None]:
        yield

    async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
        self.calls.append((sql, args))
        oid = args[0]
        if oid not in self.status:
            return None
        return {
            "id": oid,
            "message_id": f"m-{oid}",
            "destination_name": "OB1",
            "attempts": 3,
            "status": self.status[oid],
        }

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        self.calls.append((sql, args))
        return [
            {
                "id": oid,
                "message_id": f"m-{oid}",
                "destination_name": None if oid == "n" else "GONE",
                "handler_name": "GONE",
                "channel_id": "GONE",
                "seq": seq,
            }
            for seq, oid in _rows_in_neither_order(self.status)
        ]

    async def execute(self, sql: str, *args: Any, **_kw: Any) -> str:
        self.calls.append((sql, args))
        return "UPDATE 0" if args[4] in self.misses else "UPDATE 1"


def _pg_store(conn: _PgConn) -> tuple[PostgresStore, list[str]]:
    store = object.__new__(PostgresStore)
    store._cipher = IdentityCipher()
    store._leader_epoch = None
    store._lease_key = None
    store.fenced_writes = 0
    order: list[str] = []

    @asynccontextmanager
    async def acquire(**_kw: Any) -> AsyncIterator[_PgConn]:
        yield conn

    async def event(_c: Any, mid: str, kind: str, *_a: Any, **_k: Any) -> None:
        order.append(f"event:{kind}:{mid}")

    async def lock_finalize(_c: Any, mids: Any) -> None:
        order.append(f"finalize-lock:{','.join(sorted(set(mids)))}")

    async def finalize(_c: Any, mid: str, _now: float) -> None:
        order.append(f"finalize:{mid}")

    async def pre_read(sql: str, *args: Any) -> list[dict[str, Any]]:
        conn.calls.append((sql, args))
        return [{"id": oid, "status": conn.status[oid]} for oid in args[0] if oid in conn.status]

    store._timed_acquire = acquire  # type: ignore[method-assign]
    store._fetchall = pre_read  # type: ignore[method-assign]
    store._event = event  # type: ignore[method-assign,assignment]
    store._lock_finalize_batch = lock_finalize  # type: ignore[method-assign,assignment]
    store._maybe_finalize_message = finalize  # type: ignore[method-assign,assignment]
    return store, order


def _pg_updates(conn: _PgConn) -> list[tuple[str, tuple[Any, ...]]]:
    return [(s, a) for s, a in conn.calls if s.startswith("UPDATE queue SET status")]


async def test_postgres_dead_now_reads_under_a_lock_and_declines_a_resolved_row() -> None:
    for status in ("done", "dead", "cancelled"):
        conn = _PgConn({"a": status})
        store, order = _pg_store(conn)

        assert await store.dead_letter_now("a", "late", now=1.0) is False, status

        assert conn.calls[0][0].endswith("FOR UPDATE"), status
        assert _pg_updates(conn) == [] and order == [], status


async def test_postgres_dead_now_still_lands_on_an_open_row() -> None:
    """The positive control: C2 needs the write to land on an INFLIGHT or PENDING row."""
    for status in ("inflight", "pending"):
        conn = _PgConn({"a": status})
        store, order = _pg_store(conn)

        assert await store.dead_letter_now("a", "late", now=1.0) is True, status

        assert [a[4] for _s, a in _pg_updates(conn)] == ["a"], status
        assert order == ["event:dead:m-a", "finalize:m-a"], status


async def test_postgres_batch_locks_in_the_callers_order_and_declines() -> None:
    """Locks follow the caller's order, the order mark_batch_done's UPDATEs take them in. The head is
    the first open member, and the resolved one gets no UPDATE, event or finalize."""
    for write in ("dead_letter_batch", "mark_batch_failed"):
        conn = _PgConn({"c": "inflight", "a": "done", "b": "pending"})
        store, order = _pg_store(conn)
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)

        outcome = await getattr(store, write)(["c", "a", "b", "gone"], *args, now=1.0)

        reads = [(s, a) for s, a in conn.calls if s.startswith("SELECT *")]  # the locked reads
        assert [a[0] for _s, a in reads] == ["c", "a", "b", "gone"], write
        assert all(s.endswith("FOR UPDATE") for s, _a in reads), write
        assert [a[4] for _s, a in _pg_updates(conn)] == ["c", "b"], write
        assert order == ["event:dead:m-c", "event:dead:m-b", "finalize:m-b", "finalize:m-c"], write
        if write == "dead_letter_batch":
            assert outcome == 2, write  # the count of rows it wrote
        if write == "mark_batch_failed":
            assert (outcome.head_id, outcome.dead, outcome.dead_messages) == (
                "c",
                2,
                ("m-c", "m-b"),
            )


async def test_postgres_a_resolved_head_does_not_decide_the_batch() -> None:
    """A delivered head at the cap must not kill an open member below it, so the head is the first
    open member: here that member's attempts (3) are under a cap of 5, so it re-pends."""
    conn = _PgConn({"a": "done", "b": "inflight"})
    store, _order = _pg_store(conn)
    # The fake reports 3 attempts on every row: the cap of 3 would kill b, the cap of 5 re-pends it.
    failed = await store.mark_batch_failed(["a", "b"], "late", RetryPolicy(max_attempts=5), now=1.0)

    assert (failed.head_id, failed.dead, failed.retry_at is not None) == ("b", 0, True)


async def test_postgres_a_batch_with_every_member_resolved_writes_nothing() -> None:
    for write in ("dead_letter_batch", "mark_batch_failed"):
        conn = _PgConn({"a": "done", "b": "cancelled"})
        store, order = _pg_store(conn)
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)

        outcome = await getattr(store, write)(["a", "b"], *args, now=1.0)

        assert _pg_updates(conn) == [] and order == [], write
        if write == "dead_letter_batch":
            assert outcome == 0, write
        if write == "mark_batch_failed":
            assert (outcome.dead, outcome.dead_messages, outcome.retry_at) == (0, (), None)


async def test_postgres_sweep_writes_before_the_finalize_lock_and_counts_only_its_changes() -> None:
    """BACKLOG #5729: the UPDATEs run in seq order, each with a status term, and the finalize lock
    comes after them, naming only the changed rows. A row settled meanwhile gets nothing, and a NULL
    lane cannot raise in the log line after the commit."""
    conn = _PgConn(
        {"c": "pending", "a": "inflight", "b": "pending", "n": "pending"},
        misses=frozenset({"b"}),
    )
    store, order = _pg_store(conn)

    assert await store.dead_letter_missing_destinations({"OB1"}, now=1.0) == 3

    assert conn.calls[0][0].startswith("SELECT") and ", seq FROM queue" in conn.calls[0][0]
    updates = _pg_updates(conn)
    assert [a[4] for _s, a in updates] == ["c", "a", "b", "n"]
    assert all(s.endswith(" AND status IN ($6, $7)") for s, _a in updates)
    assert all(a[5:] == ("pending", "inflight") for _s, a in updates)
    assert order == [
        "event:dead:m-c",
        "event:dead:m-a",
        "event:dead:m-n",
        "finalize-lock:m-a,m-c,m-n",
        "finalize:m-a",
        "finalize:m-c",
        "finalize:m-n",
    ]


async def test_postgres_every_sweep_shares_the_order_and_skips_a_settled_row() -> None:
    for sweep in (
        "dead_letter_missing_destinations",
        "dead_letter_missing_handlers",
        "dead_letter_missing_inbounds",
    ):
        conn = _PgConn({"b": "pending", "a": "pending"}, misses=frozenset({"a"}))
        store, order = _pg_store(conn)

        assert await getattr(store, sweep)({"OB1"}, now=1.0) == 1, sweep

        assert order == ["event:dead:m-b", "finalize-lock:m-b", "finalize:m-b"], sweep


async def test_postgres_a_sweep_whose_every_row_settled_takes_no_finalize_lock() -> None:
    for sweep in (
        "dead_letter_missing_destinations",
        "dead_letter_missing_handlers",
        "dead_letter_missing_inbounds",
    ):
        conn = _PgConn({"a": "pending"}, misses=frozenset({"a"}))
        store, order = _pg_store(conn)
        assert await getattr(store, sweep)({"OB1"}, now=1.0) == 0, sweep
        assert order == [], sweep


# --- SQL Server -----------------------------------------------------------------------------------


class _RowCursor(_Cursor):
    """Answers each locked read and each sweep's candidate read from ``status``. A sweep UPDATE's
    OUTPUT rowset is empty for an id in ``misses``, a row settled after the unlocked read. Event
    statements are recorded in ``order``, which the store's finalize stubs share."""

    def __init__(self, status: dict[str, str], *, misses: frozenset[str] = frozenset()) -> None:
        super().__init__()
        self.status = status
        self.misses = misses
        self.order: list[str] = []
        self._params: tuple[Any, ...] = ()

    async def execute(self, sql: str, params: Any = ()) -> None:
        await super().execute(sql, params)
        self._params = tuple(params)
        if sql.startswith("EVENT "):
            self.order.append(sql.removeprefix("EVENT "))

    async def fetchone(self) -> Any:
        oid = self._params[0] if self._params else None
        if oid not in self.status:
            return None
        if self._last.startswith("SELECT message_id, destination_name, attempts, status"):
            return (f"m-{oid}", "OB1", 3, self.status[oid])
        if self._last.startswith("SELECT message_id, destination_name, status"):
            return (f"m-{oid}", "OB1", self.status[oid])
        return None

    async def fetchall(self) -> list[Any]:
        if self._last.startswith("SELECT id, message_id"):
            return [
                (oid, f"m-{oid}", None if oid == "n" else "GONE", seq)
                for seq, oid in _rows_in_neither_order(self.status)
            ]
        if self._last.startswith("UPDATE queue SET status"):
            oid = self._params[4]
            return [] if oid in self.misses else [(oid,)]
        return []


def _mssql(cur: _RowCursor, *, epoch: int | None = None) -> tuple[SqlServerStore, _Conn, list[Any]]:
    conn = _Conn()
    store, released = _store(cur, conn, epoch=epoch)
    store._message_events = None  # type: ignore[assignment]

    async def event(_c: Any, mid: str, kind: str, *_a: Any, **_k: Any) -> None:
        cur.order.append(f"event:{kind}:{mid}")

    def event_stmt(mid: str, kind: str, *_a: Any, **_k: Any) -> tuple[str, tuple[Any, ...]]:
        return (f"EVENT event:{kind}:{mid}", ())

    async def prepare_event(_kind: str, _detail: Any, build: Any) -> Any:
        return build()

    async def lock_finalize(_c: Any, mids: Any) -> None:
        cur.order.append(f"finalize-lock:{','.join(sorted(set(mids)))}")

    async def finalize(_c: Any, mid: str, _now: float) -> None:
        cur.order.append(f"finalize:{mid}")

    async def commit_read(_conn: Any) -> None:
        cur.order.append("commit-read")

    store._event = event  # type: ignore[method-assign,assignment]
    store._event_stmt = event_stmt  # type: ignore[method-assign,assignment]
    store._prepare_event = prepare_event  # type: ignore[method-assign,assignment]
    store._lock_finalize_batch = lock_finalize  # type: ignore[method-assign,assignment]
    store._maybe_finalize = finalize  # type: ignore[method-assign,assignment]
    store._commit_read = commit_read  # type: ignore[method-assign,assignment]

    async def pre_read(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        cur.calls.append((sql, tuple(params)))
        return [{"id": oid, "status": cur.status[oid]} for oid in params if oid in cur.status]

    store._fetchall = pre_read  # type: ignore[method-assign]
    return store, conn, released


async def test_sqlserver_dead_now_reads_under_updlock_and_declines_a_resolved_row() -> None:
    """The decline happens before the UPDATE, so with an epoch armed an empty OUTPUT rowset still
    means the fence alone: no UPDATE runs, nothing is counted or re-pended."""
    for epoch in (None, 5):
        for status in ("done", "dead", "cancelled"):
            cur = _RowCursor({"a": status})
            store, conn, released = _mssql(cur, epoch=epoch)

            assert await store.dead_letter_now("a", "late", now=1.0) is False

            assert "WITH (UPDLOCK, ROWLOCK)" in cur.calls[0][0], (epoch, status)
            assert _updates(cur) == [] and cur.order == ["commit-read"], (epoch, status)
            assert released == [] and store.fenced_writes == 0, (epoch, status)
            assert conn.commits == 0 and store.committed_txns == 0, (epoch, status)


async def test_sqlserver_a_fence_miss_on_an_open_row_still_fires_after_the_lock() -> None:
    """The negative twin: a row still open reaches the fenced UPDATE, so an empty OUTPUT rowset there
    is the fence, and D1 re-pends it."""
    cur = _RowCursor({"a": "inflight"}, misses=frozenset({"a"}))
    store, conn, released = _mssql(cur, epoch=5)

    assert await store.dead_letter_now("a", "late", now=1.0) is False  # the fence, not a write

    assert released == [["a"]] and store.fenced_writes == 1 and conn.commits == 0


async def test_sqlserver_batch_locks_in_the_callers_order_and_declines() -> None:
    for write in ("dead_letter_batch", "mark_batch_failed"):
        cur = _RowCursor({"c": "inflight", "a": "done", "b": "pending"})
        store, _conn, released = _mssql(cur)
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)

        outcome = await getattr(store, write)(["c", "a", "b", "gone"], *args, now=1.0)

        reads = [(s, p) for s, p in cur.calls if "UPDLOCK" in s]  # the locked reads
        assert [p[0] for _s, p in reads] == ["c", "a", "b", "gone"], write
        assert all("WITH (UPDLOCK, ROWLOCK)" in s for s, _p in reads), write
        assert [p[4] for _s, p in _updates(cur)] == ["c", "b"], write
        assert cur.order == [
            "event:dead:m-c",
            "event:dead:m-b",
            "finalize:m-b",
            "finalize:m-c",
        ], write
        assert released == [], write
        if write == "dead_letter_batch":
            assert outcome == 2, write  # the count of rows it wrote
        if write == "mark_batch_failed":
            assert (outcome.head_id, outcome.dead, outcome.dead_messages) == (
                "c",
                2,
                ("m-c", "m-b"),
            )


async def test_sqlserver_a_resolved_head_does_not_decide_the_batch() -> None:
    cur = _RowCursor({"a": "done", "b": "inflight"})
    store, _conn, _released = _mssql(cur)

    failed = await store.mark_batch_failed(["a", "b"], "late", RetryPolicy(max_attempts=5), now=1.0)

    assert (failed.head_id, failed.dead, failed.retry_at is not None) == ("b", 0, True)


async def test_sqlserver_sweep_writes_before_the_finalize_lock_and_counts_only_its_changes() -> (
    None
):
    """BACKLOG #5729: the UPDATEs run in seq order, each with a status term and an OUTPUT clause; the
    finalize lock comes after them, naming only the rows changed; a NULL lane cannot raise in the log
    line."""
    cur = _RowCursor(
        {"c": "pending", "a": "inflight", "b": "pending", "n": "pending"},
        misses=frozenset({"b"}),
    )
    store, conn, _released = _mssql(cur)

    assert await store.dead_letter_missing_destinations({"OB1"}, now=1.0) == 3

    assert ", seq FROM queue" in cur.calls[0][0]
    updates = _updates(cur)
    assert [p[4] for _s, p in updates] == ["c", "a", "b", "n"]
    assert all(
        s.endswith(" OUTPUT inserted.id WHERE id=? AND status IN (?, ?)") for s, _p in updates
    )
    assert all(p[5:] == ("pending", "inflight") for _s, p in updates)
    assert cur.order == [
        "event:dead:m-c",
        "event:dead:m-a",
        "event:dead:m-n",
        "finalize-lock:m-a,m-c,m-n",
        "finalize:m-a",
        "finalize:m-c",
        "finalize:m-n",
    ]
    assert conn.commits == 1


async def test_sqlserver_every_sweep_shares_the_order_and_skips_a_settled_row() -> None:
    for sweep in (
        "dead_letter_missing_destinations",
        "dead_letter_missing_handlers",
        "dead_letter_missing_inbounds",
    ):
        cur = _RowCursor({"b": "pending", "a": "pending"}, misses=frozenset({"a"}))
        store, _conn, _released = _mssql(cur)

        assert await getattr(store, sweep)({"OB1"}, now=1.0) == 1, sweep

        expected_event = ["event:dead:m-b"]
        assert cur.order == [*expected_event, "finalize-lock:m-b", "finalize:m-b"], sweep


async def test_sqlserver_a_sweep_whose_every_row_settled_takes_no_finalize_lock() -> None:
    for sweep in (
        "dead_letter_missing_destinations",
        "dead_letter_missing_handlers",
        "dead_letter_missing_inbounds",
    ):
        cur = _RowCursor({"a": "pending"}, misses=frozenset({"a"}))
        store, conn, _released = _mssql(cur)
        assert await getattr(store, sweep)({"OB1"}, now=1.0) == 0, sweep
        assert cur.order == ["commit-read"] and conn.commits == 0, sweep


# --- the reasons are sealed before the first row lock (BACKLOG #5724, review F2) -----------------


def _recording_seal(calls: list[tuple[str, tuple[Any, ...]]]) -> Any:
    """An ``_aenc`` that records each seal in the statement log, so a test can read whether a seal
    ran before or after a locked read."""

    async def aenc(value: str | None, *, aad: bytes) -> str | None:
        calls.append(("SEAL", (aad,)))
        return value

    return aenc


def _seals_around_first_lock(calls: list[tuple[str, tuple[Any, ...]]]) -> tuple[int, int]:
    """``(seals before the first locked read, seals after it)``. The unlocked pre-read that picks
    the open members is not a lock."""
    first_lock = next(
        i for i, (s, _a) in enumerate(calls) if s.endswith("FOR UPDATE") or "UPDLOCK" in s
    )
    before = sum(1 for s, _a in calls[:first_lock] if s == "SEAL")
    after = sum(1 for s, _a in calls[first_lock:] if s == "SEAL")
    return before, after


async def test_postgres_batch_seals_every_reason_before_the_first_row_lock() -> None:
    """A slow key service must not run while a batch's rows are locked: every reason, one per
    distinct id, is sealed before the first ``FOR UPDATE`` read, and none after it. ``_event`` is
    stubbed here, so the event detail's own seal is not counted."""
    for write in ("dead_letter_batch", "mark_batch_failed"):
        conn = _PgConn({"c": "inflight", "a": "done", "b": "pending"})
        store, _order = _pg_store(conn)
        store._aenc = _recording_seal(conn.calls)  # type: ignore[method-assign]
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)

        await getattr(store, write)(["c", "a", "b", "c"], *args, now=1.0)

        # c and b are open, c is named twice and sealed once, and the done a spends no seal.
        assert _seals_around_first_lock(conn.calls) == (2, 0), write
        assert {a[2] for _s, a in _pg_updates(conn)} == {"late"}, write


async def test_sqlserver_batch_seals_every_reason_before_the_first_row_lock() -> None:
    for write in ("dead_letter_batch", "mark_batch_failed"):
        cur = _RowCursor({"c": "inflight", "a": "done", "b": "pending"})
        store, _conn, _released = _mssql(cur)
        store._aenc = _recording_seal(cur.calls)  # type: ignore[method-assign]
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)

        await getattr(store, write)(["c", "a", "b", "b"], *args, now=1.0)

        assert _seals_around_first_lock(cur.calls) == (2, 0), write  # b twice, sealed once
        assert {p[2] for _s, p in _updates(cur)} == {"late"}, write


async def test_a_batch_with_no_open_member_makes_no_key_service_call() -> None:
    """Every member resolved or gone: no seal, so a key service that is down does not turn a no-op
    into a raise, and no AES-GCM invocation is spent on ciphertext nobody writes."""

    async def refuse(_value: str | None, *, aad: bytes) -> str | None:
        raise AssertionError("sealed a reason no member needed")

    for write, policy in (
        ("dead_letter_batch", None),
        ("mark_batch_failed", _AT_CAP),
        ("mark_batch_failed", _RETRYING),  # the retry branch skips a resolved member too
    ):
        args: tuple[Any, ...] = ("late",) if policy is None else ("late", policy)
        conn = _PgConn({"a": "done", "b": "cancelled"})
        store, _order = _pg_store(conn)
        store._aenc = refuse  # type: ignore[method-assign,assignment]
        await getattr(store, write)(["a", "b", "gone"], *args, now=1.0)
        cur = _RowCursor({"a": "done", "b": "dead"})
        mssql, _conn, _released = _mssql(cur)
        mssql._aenc = refuse  # type: ignore[method-assign,assignment]
        await getattr(mssql, write)(["a", "b", "gone"], *args, now=1.0)


async def test_a_member_that_reopened_after_the_pre_read_is_still_sealed() -> None:
    """The pre-read saw the member resolved; under its lock it is open again (a replay between),
    so its reason is sealed then, and the write still carries one."""
    for write in ("dead_letter_batch", "mark_batch_failed"):
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)
        conn = _PgConn({"a": "pending"})
        store, _order = _pg_store(conn)

        async def stale_pre_read(sql: str, *a: Any) -> list[dict[str, Any]]:
            return [{"id": "a", "status": "done"}]

        store._fetchall = stale_pre_read  # type: ignore[method-assign]
        store._aenc = _recording_seal(conn.calls)  # type: ignore[method-assign]
        await getattr(store, write)(["a"], *args, now=1.0)
        assert _seals_around_first_lock(conn.calls) == (0, 1), write
        assert [a[2] for _s, a in _pg_updates(conn)] == ["late"], write


async def test_the_retry_branch_seals_no_resolved_member_under_the_locks() -> None:
    """Round 2: on the retry branch a resolved member reached the seal fallback under the batch's
    locks. Only the open members' reasons are sealed, all before the first lock."""
    conn = _PgConn({"c": "inflight", "a": "done", "b": "cancelled"})
    store, _order = _pg_store(conn)
    store._aenc = _recording_seal(conn.calls)  # type: ignore[method-assign]
    failed = await store.mark_batch_failed(["c", "a", "b"], "late", _RETRYING, now=1.0)
    assert failed.retry_at is not None
    assert _seals_around_first_lock(conn.calls) == (1, 0)
    assert [a[4] for _s, a in _pg_updates(conn)] == ["c"]

    cur = _RowCursor({"c": "inflight", "a": "done", "b": "cancelled"})
    mssql, _conn, _released = _mssql(cur)
    mssql._aenc = _recording_seal(cur.calls)  # type: ignore[method-assign]
    await mssql.mark_batch_failed(["c", "a", "b"], "late", _RETRYING, now=1.0)
    assert _seals_around_first_lock(cur.calls) == (1, 0)
    assert [p[4] for _s, p in _updates(cur)] == ["c"]


async def test_sqlserver_a_member_that_reopened_after_the_pre_read_is_still_sealed() -> None:
    for write in ("dead_letter_batch", "mark_batch_failed"):
        args: tuple[Any, ...] = ("late", _AT_CAP) if write == "mark_batch_failed" else ("late",)
        cur = _RowCursor({"a": "pending"})
        store, _conn, _released = _mssql(cur)

        async def stale_pre_read(sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
            return [{"id": "a", "status": "done"}]

        store._fetchall = stale_pre_read  # type: ignore[method-assign]
        store._aenc = _recording_seal(cur.calls)  # type: ignore[method-assign]
        await getattr(store, write)(["a"], *args, now=1.0)
        assert _seals_around_first_lock(cur.calls) == (0, 1), write
        assert [p[2] for _s, p in _updates(cur)] == ["late"], write
