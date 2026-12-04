# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #2394, the last slice: the cancel exits engine PR 2692 left open.

* **A cancelled call that has not entered the gate never runs.** A cancellation that landed after
  aioodbc handed a call to its executor, but before that call took the gate's lock, left a call
  the gate did not know about. A cleanup's close then raced it for the lock, and the call could
  run after the close, or on a connection already lent again.
* **A cancel during cursor creation.** The cursor a cancelled ``cursor()`` call made reached
  nobody and was left for the collector, possibly after its connection closed. The DATABASE twin,
  whose borrow also went back to its pool while that call ran, is in
  ``tests/test_backlog2394_database_gate.py``.
* **The SQL Server store's claim-holder exits.** A cancelled open awaited ``conn.close()``, which
  waits for the ``cursor()`` call it cancelled, and the cursor that call made was never closed.
  A cancelled claim's discard closed the holder through a shielded close it waited on, so the
  cancellation waited for the claim statement, and a second cancellation still awaited the close
  it had cut short (BACKLOG #2395 step 3).

Each arm drives a real call site against the shared fakes (``tests/_odbc_cancel_fakes.py``): a
real thread pool, and raw stand-ins that record a use of a freed handle instead of crashing on it.
Synthetic data only; no driver, no database.
"""

from __future__ import annotations

import asyncio
import gc
import threading
import time
from collections.abc import AsyncIterator, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any

import pytest

from messagefoundry.odbc_call_gate import install_call_gate
from messagefoundry.store.sqlserver import SqlServerStore
from tests._odbc_cancel_fakes import (
    DEL_CLOSE,
    USE_AFTER_FREE,
    WAIT,
    AioConn,
    Pool,
    RawConn,
    always,
    bare_store,
    cancel_once_started,
    cancelled_at_once,
    never,
    wait_for_entry,
    wait_until,
)

_CLAIM = "SELECT 1 AS claim"


class _Executor(ThreadPoolExecutor):
    """A thread pool that counts the calls it is handed and keeps the newest one's future, so an
    arm can tell when a worker has started that call, past the point where a cancel makes the pool
    skip it. Only the newest is kept, so no finished call's result or traceback outlives it."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.submitted = 0
        self.newest: Future[Any] | None = None

    def submit[**P, T](self, fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> Future[T]:
        future = super().submit(fn, *args, **kwargs)
        self.submitted += 1
        self.newest = future
        return future


@dataclass
class _Rig:
    executor: _Executor
    log: list[str] = field(default_factory=list)
    release: threading.Event = field(default_factory=threading.Event)
    started: threading.Event = field(default_factory=threading.Event)

    def conn(self, **kw: Any) -> AioConn:
        # A held call on an executor thread returns only when the test sets ``release``, as in the
        # SQL Server gate-coverage rig: with the shared fakes' 5 s bound, a runner slower than that
        # before the cancel let the statement return first. The fixture sets ``release`` before it
        # shuts the executor down. A held call on the loop thread keeps the bound (``RawConn.hold``).
        kw.setdefault("hold_timeout", None)
        return AioConn(RawConn(self.log, self.release, self.started, **kw), self.executor)


@pytest.fixture
async def rig() -> AsyncIterator[_Rig]:
    # More than one worker, so a close submitted during a call CAN run beside it.
    executor = _Executor(max_workers=4, thread_name_prefix="test-2394c")
    r = _Rig(executor)
    try:
        yield r
    finally:
        r.release.set()  # never leave a worker parked if an arm failed early
        executor.shutdown(wait=True)


# --- the gate ------------------------------------------------------------------------------------


async def _waiting_on_the_gate(rig: _Rig) -> None:
    """Wait until a worker has started the call scheduled just before this, beside the held
    statement, so it waits on the gate's lock behind it. Call it before the arm yields to the loop
    again, so the call is the next one the executor is handed. Until a worker marks its future
    running, the executor skips it on a cancel by itself, and an arm built on that window would
    pass or fail without the gate. Waiting only for the queue to empty, then 50 ms, left that window
    open on a slow runner: a cancelled close never ran at all (the windows-2025 test shard). A call
    that has already finished counts as started too, so a gate that let it run beside the
    statement is reported by the arm's own assertion rather than as a rig fault."""
    before = rig.executor.submitted

    def started() -> bool:
        newest = rig.executor.newest
        return (
            rig.executor.submitted > before
            and newest is not None
            and (newest.running() or newest.done())
        )

    assert await wait_until(started), "no worker started the call beside the statement"
    await asyncio.sleep(0.05)  # the worker's few bytecodes between starting the call and the lock


async def test_a_call_cancelled_before_it_entered_the_gate_never_runs(rig: _Rig) -> None:
    """A commit whose task was cancelled while it waited for the gate, behind a running
    statement. Red before this slice: the commit ran once the statement returned, on a connection
    its cancelled owner had already given up."""
    conn = rig.conn(blocks=always)
    install_call_gate(conn)
    cur = await conn.cursor()
    statement = asyncio.ensure_future(cur.execute(_CLAIM))
    assert await asyncio.to_thread(rig.started.wait, WAIT), "the statement never started"

    commit = asyncio.ensure_future(conn.commit())
    await _waiting_on_the_gate(rig)
    commit.cancel()
    await cancelled_at_once(commit)

    rig.release.set()
    await asyncio.wait_for(statement, WAIT)
    await asyncio.wait_for(cur.close(), WAIT)  # a later call: the gate is free again
    assert "cursor.close" in rig.log
    assert "commit" not in rig.log, rig.log
    assert USE_AFTER_FREE not in rig.log, rig.log


async def test_a_close_cancelled_before_it_entered_the_gate_still_runs_inside_it(rig: _Rig) -> None:
    """The one call the skip leaves alone. Skipped, a cancelled close would leave its handle for
    aioodbc's ``__del__`` or the collector, outside the gate; it runs once the statement returns."""
    conn = rig.conn(blocks=always)
    install_call_gate(conn)
    cur = await conn.cursor()
    statement = asyncio.ensure_future(cur.execute(_CLAIM))
    assert await asyncio.to_thread(rig.started.wait, WAIT), "the statement never started"

    closing = asyncio.ensure_future(conn.close())
    await _waiting_on_the_gate(rig)
    closing.cancel()
    await cancelled_at_once(closing)
    assert "conn.close" not in rig.log, "the arm is vacuous: the close ran beside the statement"

    rig.release.set()
    await asyncio.wait_for(statement, WAIT)
    await wait_for_entry(rig.log, "conn.close")
    assert rig.log.index("execute:end") < rig.log.index("conn.close"), rig.log
    assert USE_AFTER_FREE not in rig.log, rig.log


async def test_a_cancel_the_loop_has_not_yet_called_back_on_still_skips_the_call(
    rig: _Rig,
) -> None:
    """Round 2 of this slice's review: the cancel was first marked by a done callback, which the
    loop runs on a later turn. Here the statement returns and the commit's task is cancelled in one
    turn, and the loop stays busy, so the worker takes the lock before any callback runs. Red with
    the callback mark: the cancelled commit ran. The worker now reads the future's own state."""
    conn = rig.conn(blocks=always)
    install_call_gate(conn)
    cur = await conn.cursor()
    statement = asyncio.ensure_future(cur.execute(_CLAIM))
    assert await asyncio.to_thread(rig.started.wait, WAIT), "the statement never started"
    commit = asyncio.ensure_future(conn.commit())
    await _waiting_on_the_gate(rig)

    rig.release.set()
    commit.cancel()
    time.sleep(0.2)  # noqa: ASYNC251 - deliberately hold the loop: no callback runs meanwhile
    await cancelled_at_once(commit)
    await asyncio.wait_for(statement, WAIT)
    assert "execute:end" in rig.log
    assert "commit" not in rig.log, rig.log


async def test_an_uncancelled_call_waiting_on_the_gate_still_runs(rig: _Rig) -> None:
    """The control: a call that waits behind a running one, and is not cancelled, runs after it."""
    conn = rig.conn(blocks=always)
    install_call_gate(conn)
    cur = await conn.cursor()
    statement = asyncio.ensure_future(cur.execute(_CLAIM))
    assert await asyncio.to_thread(rig.started.wait, WAIT), "the statement never started"
    commit = asyncio.ensure_future(conn.commit())
    await _waiting_on_the_gate(rig)

    rig.release.set()
    await asyncio.wait_for(asyncio.gather(statement, commit), WAIT)
    assert rig.log.index("execute:end") < rig.log.index("commit"), rig.log


# --- the SQL Server store's claim holder ---------------------------------------------------------


def _holder_store(rig: _Rig, conns: list[AioConn], **raw_kw: Any) -> SqlServerStore:
    """A store with only what the claim holder reads, whose dedicated connections are ``rig``'s."""
    store = bare_store(Pool(rig.conn()))
    store._claim_holders = {}
    store._claim_holders_closed = False
    store._claim_holders_open = 0
    store._claim_holders_opened_total = 0
    store._claim_holders_discarded_total = 0

    async def connect() -> AioConn:
        conn = rig.conn(**raw_kw)
        conns.append(conn)
        return conn

    store._connect_claim_conn = connect  # type: ignore[method-assign]
    return store


async def _closes_cursor_then_connection_once(rig: _Rig, conns: list[AioConn]) -> None:
    """Let the driver call return, then require the cursor and then the connection to close, each
    once, through the gate, with nothing left for aioodbc's ``__del__`` to close."""
    rig.release.set()
    await wait_for_entry(rig.log, "conn.close")
    conns.clear()
    gc.collect()
    log = rig.log
    assert USE_AFTER_FREE not in log and DEL_CLOSE not in log, log
    assert log.count("cursor.close") == 1 and log.count("conn.close") == 1, log
    assert log.index("cursor.close") < log.index("conn.close"), log


async def test_a_claim_holder_open_cancelled_in_cursor_creation_does_not_wait(rig: _Rig) -> None:
    """Red before this slice: the open's except arm awaited ``conn.close()``, which the gate holds
    behind the ``cursor()`` call the cancellation cut short, so the cancellation waited for it; and
    the cursor that call made was never closed. Now the cancellation propagates at once, and the
    cursor, then the connection, close through the gate as that call returns."""
    conns: list[AioConn] = []
    store = _holder_store(rig, conns, blocks=never, block_cursor=True)
    task = await cancel_once_started(rig.started, store._open_claim_holder("ingress"))
    await cancelled_at_once(task)
    assert not {"cursor:end", "cursor.close", "conn.close"} & set(rig.log), rig.log

    del task
    await _closes_cursor_then_connection_once(rig, conns)
    assert rig.log.index("cursor:end") < rig.log.index("cursor.close"), rig.log
    assert store._claim_holders_open == 0 and store._claim_holders_opened_total == 0


async def test_a_claim_cancelled_mid_statement_discards_its_holder_without_waiting(
    rig: _Rig,
) -> None:
    """Red before this slice: the discard awaited a shielded close of the cursor, which the gate
    holds behind the claim statement, so the cancellation waited for that statement. Now the
    holder goes to the gate with no await, and closes once the statement has returned."""
    conns: list[AioConn] = []
    store = _holder_store(rig, conns, blocks=lambda sql: sql == _CLAIM)

    async def claim() -> None:
        async with store._claim_holder_ctx("ingress") as holder:
            await holder.cur.execute(_CLAIM)

    task = await cancel_once_started(rig.started, claim())
    await cancelled_at_once(task)
    assert "execute:end" not in rig.log, "the arm is vacuous: the statement had already returned"
    assert not {"cursor.close", "conn.close"} & set(rig.log), rig.log
    assert store._claim_holders.get("ingress", []) == []
    assert store._claim_holders_discarded_total == 1 and store._claim_holders_open == 0

    del task
    await _closes_cursor_then_connection_once(rig, conns)
    assert rig.log.index("execute:end") < rig.log.index("cursor.close"), rig.log


async def test_a_second_cancel_during_a_holder_discard_does_not_wait_for_the_close(
    rig: _Rig,
) -> None:
    """BACKLOG #2395 step 3. A claim failed with an ordinary error, so its discard closes the
    holder and waits for that close; the close is slow. Red before this slice: a cancellation
    landing there still awaited the close it had cut short. Now it propagates at once, and the
    close goes on: the cursor, then the connection, each once."""
    conns: list[AioConn] = []
    store = _holder_store(rig, conns, blocks=never, block_cursor_close=True)

    async def claim() -> None:
        async with store._claim_holder_ctx("ingress"):
            raise RuntimeError("claim refused by the stand-in server")

    task = await cancel_once_started(rig.started, claim())
    await cancelled_at_once(task)
    assert "cursor.close:start" in rig.log, "the arm is vacuous: the cancel missed the close"
    assert not {"cursor.close", "conn.close"} & set(rig.log), rig.log

    del task
    await _closes_cursor_then_connection_once(rig, conns)
    assert store._claim_holders_discarded_total == 1 and store._claim_holders_open == 0


async def test_a_cancel_during_holder_teardown_still_closes_every_holder(rig: _Rig) -> None:
    """Round 2 of this slice's review: teardown awaited each holder's close in turn, after it had
    cleared the free lists, so a cancellation during the first close left the rest unclosed. Every
    close now starts before any is waited on, and the wait never cancels them."""
    conns: list[AioConn] = []
    store = _holder_store(rig, conns, blocks=never, block_cursor_close=True)
    store._claim_holders["ingress"] = [
        await store._open_claim_holder("ingress"),
        await store._open_claim_holder("ingress"),
    ]
    task = await cancel_once_started(rig.started, store._close_claim_holders())
    await cancelled_at_once(task)
    assert store._claim_holders == {} and store._claim_holders_open == 0

    rig.release.set()
    assert await wait_until(lambda: rig.log.count("conn.close") == 2), rig.log
    assert USE_AFTER_FREE not in rig.log, rig.log
    assert rig.log.count("cursor.close") == 2, rig.log


async def test_an_ordinary_holder_open_and_claim_close_nothing(rig: _Rig) -> None:
    """The control: with no failure the holder is gated, kept for the next claim, and nothing on
    it is closed."""
    rig.release.set()
    conns: list[AioConn] = []
    store = _holder_store(rig, conns, blocks=never)
    async with store._claim_holder_ctx("ingress") as holder:
        await holder.cur.execute(_CLAIM)
    assert store._claim_holders["ingress"] == [holder]
    assert store._claim_holders_open == 1
    assert not {"cursor.close", "conn.close"} & set(rig.log), rig.log
