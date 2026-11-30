# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5891: a ``DatabaseRef`` statement past its wall-clock bound is cancelled, its connection
discarded, and a call a sync leaves running is capped as docs/CONNECTIONS.md, *The statement
timeout*, states.

Decided under the owner's delegation of 2026-11-29 (decision d20261129T034309483-3f6d80). Before
this, the bound abandoned the statement and nothing more: the call ran on, its connection went back
to the pool once it returned, and each later pass could abandon another, one held connection,
server session and worker thread per pass. Now the expiry issues ``SQLCancel`` (pyodbc 5.3.0's
``Cursor.cancel``) through the call gate, the connection is closed rather than returned, and a sync
of the set is refused while the call it abandoned is still running.

The arms drive the real sync against the shared aioodbc fakes (``tests/_odbc_cancel_fakes.py``): a
real thread pool, the real call gate, and raw stand-ins that record a use of a freed handle. Synthetic
data only; no driver, no database.
"""

from __future__ import annotations

import asyncio
import sys
import threading
import types
from collections.abc import AsyncIterator, Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings, ReferenceSettings
from messagefoundry.config.wiring import DatabaseRef, ReferenceSpec
from messagefoundry.odbc_call_gate import CallGate
from messagefoundry.pipeline import reference_sync
from messagefoundry.pipeline.reference_sync import (
    ReferenceStatementStillRunning,
    ReferenceStatementTimedOut,
    ReferenceSyncRunner,
    _load_database_source,
)
from messagefoundry.store.store import MessageStore
from messagefoundry.transports import database
from tests._odbc_cancel_fakes import USE_AFTER_FREE, WAIT, AioConn, Pool, RawConn, wait_until

_EGRESS = EgressSettings(deny_by_default=False)
_Abandoned = dict[tuple[str, ...], list[asyncio.Future[Any]]]
_REF = "SELECT r FROM ref"
_SETTINGS: dict[str, Any] = {
    "server": "db.example",
    "database": "d",
    "statement": _REF,
    "key_column": "r",
    "statement_timeout": 1,
    "max_rows": 0,  # fetchall, which the fake cursor has
}


class _ClosingPool(Pool):
    """The shared fake pool plus aioodbc's ``close`` and ``wait_closed``, recording whether each
    connection came back to it already closed: a discard, rather than a return."""

    def __init__(self, conn: AioConn) -> None:
        super().__init__(conn)
        self.closed = False
        self.back_closed: list[bool] = []

    def close(self) -> None:
        self.closed = True

    async def release(self, conn: AioConn) -> None:
        # Recorded once the close below has ended, as aioodbc wakes a waiter only after it
        # (the reason the BACKLOG #2394 gate arms give for their own _ClosingPool).
        was_closed = conn.closed
        if self.closed and not conn.closed:
            await conn.close()
        else:
            await super().release(conn)
        self.back_closed.append(was_closed)

    async def wait_closed(self) -> None:
        await wait_until(lambda: bool(self.back_closed))


@dataclass
class _Rig:
    executor: ThreadPoolExecutor
    log: list[str] = field(default_factory=list)
    release: threading.Event = field(default_factory=threading.Event)
    started: threading.Event = field(default_factory=threading.Event)
    pools: list[_ClosingPool] = field(default_factory=list)


@pytest.fixture
async def rig() -> AsyncIterator[_Rig]:
    executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="test-5891")
    r = _Rig(executor)
    try:
        yield r
    finally:
        r.release.set()  # never leave a worker parked if an arm failed early
        executor.shutdown(wait=True)


def _serve(
    monkeypatch: pytest.MonkeyPatch,
    rig: _Rig,
    *,
    blocks: Callable[[str], bool] = lambda sql: sql == _REF,
    **raw_kw: Any,
) -> None:
    """Stand ``aioodbc`` in, one ``_ClosingPool`` per pool the sync makes, and stand the login
    role probe and the deadline's grace down, so the bound fires one second in. The pool close's
    tick is shortened too, so a sync ends well inside the fake's WAIT, which a held call outlasts
    only by that margin."""

    async def create_pool(**_kwargs: Any) -> _ClosingPool:
        raw = RawConn(rig.log, rig.release, rig.started, blocks=blocks, **raw_kw)
        pool = _ClosingPool(AioConn(raw, rig.executor))
        rig.pools.append(pool)
        return pool

    async def no_probe(*_a: object, **_k: object) -> database.LoginRoleReading:
        return database.LoginRoleReading(database.LoginRoleVerdict.CLEAN)

    module = types.ModuleType("aioodbc")
    module.create_pool = create_pool  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "aioodbc", module)
    monkeypatch.setitem(sys.modules, "pyodbc", None)  # the #2049 pooling guard becomes a no-op
    monkeypatch.setattr(database, "probe_login_roles", no_probe)
    monkeypatch.setattr(reference_sync, "_DEADLINE_GRACE_S", 0.0)
    monkeypatch.setattr(database, "_POOL_CLOSE_TIMEOUT_S", 0.1)


async def test_an_expired_statement_is_cancelled_then_its_connection_discarded(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red before the fix: no cancel was issued, so the statement ran to its own end (here the
    fake's WAIT), and the connection went back to the pool open, after a rollback. Now the cancel
    lets the statement return at once, the connection is closed rather than returned, and the
    close waits for the cancel, which lingers in the driver, before it frees the cursor."""
    _serve(monkeypatch, rig, cancel_lingers=0.2)
    with pytest.raises(ReferenceStatementTimedOut):
        await asyncio.wait_for(_load_database_source(dict(_SETTINGS), _EGRESS, name="codes"), WAIT)
    assert await wait_until(lambda: bool(rig.pools[0].back_closed)), rig.log
    log = rig.log
    assert "cursor.cancel:start" in log, "no cancel was issued at the bound"
    assert log.index("cursor.cancel:start") < log.index("execute:end"), log
    # The gate held the cursor close until the cancel had left the driver.
    assert log.index("cursor.cancel:end") < log.index("cursor.close"), log
    assert log.index("cursor.close") < log.index("conn.close"), log
    assert USE_AFTER_FREE not in log, log
    pool = rig.pools[0]
    assert pool.back_closed == [True], "the connection went back to its pool open"
    assert pool.free == [], pool.free
    assert "rollback" not in log, "the connection was settled for reuse, not discarded"


async def test_a_set_holds_at_most_one_abandoned_call(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red before the fix: each sync of a set whose source never returned dialled again and
    abandoned another call. Now a sync while the abandoned call runs is refused before anything
    is dialled, and the set syncs again once that call has returned."""
    _serve(monkeypatch, rig, honours_cancel=False)  # a driver that ignores SQLCancel
    abandoned: _Abandoned = {}
    with pytest.raises(ReferenceStatementTimedOut):
        await asyncio.wait_for(
            _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned),
            WAIT,
        )
    assert "execute:end" not in rig.log, "the arm is vacuous: the statement had returned"
    (held,) = abandoned.values()
    assert len(held) == 1 and not held[0].done()

    with pytest.raises(ReferenceStatementStillRunning, match="'codes'"):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    assert len(rig.pools) == 1, "a refused sync dialled a second session"

    rig.release.set()
    await asyncio.wait_for(held[0], WAIT)
    assert rig.log.index("execute:end") < rig.log.index("conn.close"), rig.log
    assert (
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
        == {}
    )
    assert len(rig.pools) == 2
    assert abandoned == {}


async def test_a_set_pointed_elsewhere_is_not_held_by_the_old_call(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """The cap is keyed by set and login, server and database, as the role probe is, so a reload
    that re-points a set away from a source that never returns is not refused by it."""
    _serve(monkeypatch, rig, honours_cancel=False)
    abandoned: _Abandoned = {}
    with pytest.raises(ReferenceStatementTimedOut):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    rig.release.set()  # the re-pointed set's statement returns at once
    moved = {**_SETTINGS, "server": "replica.example"}
    assert await _load_database_source(moved, _EGRESS, name="codes", abandoned=abandoned) == {}
    assert len(rig.pools) == 2


async def test_a_close_abandoned_at_the_bound_counts_against_the_cap(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """A statement that fetched its rows keeps them when the bound fires in its cursor close, but
    that close may still be draining on the connection, so the set's next sync waits for it."""
    _serve(monkeypatch, rig, blocks=lambda sql: False, block_cursor_close=True)
    abandoned: _Abandoned = {}
    rows = await asyncio.wait_for(
        _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned), WAIT
    )
    assert rows == {}
    assert "cursor.close:start" in rig.log and "cursor.close" not in rig.log, rig.log
    # The statement had returned: a cancel now would run beside the close freeing its handle.
    assert "cursor.cancel:start" not in rig.log, rig.log
    with pytest.raises(ReferenceStatementStillRunning):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    assert len(rig.pools) == 1


async def test_the_cap_is_per_set(monkeypatch: pytest.MonkeyPatch, rig: _Rig) -> None:
    _serve(monkeypatch, rig, honours_cancel=False)
    abandoned: _Abandoned = {}
    with pytest.raises(ReferenceStatementTimedOut):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    rig.release.set()  # the next statement returns at once; the abandoned one returns too
    rows = await _load_database_source(dict(_SETTINGS), _EGRESS, name="other", abandoned=abandoned)
    assert rows == {} and len(rig.pools) == 2


async def test_the_runner_refuses_a_second_abandoned_call_and_keeps_the_last_good(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """The runner hands its own record to every DATABASE load, so the cap holds across passes,
    and a refused pass leaves the set's last-good snapshot serving."""
    hang = [False]
    _serve(monkeypatch, rig, blocks=lambda sql: hang[0] and sql == _REF, honours_cancel=False)
    spec = ReferenceSpec(
        name="codes",
        source=DatabaseRef(
            server="db.example",
            database="d",
            statement=_REF,
            key_column="r",
            statement_timeout=1,
            max_rows=0,
        ),
    )
    store = await MessageStore.open(tmp_path / "r.db")
    try:
        runner = ReferenceSyncRunner(store, lambda: [spec], ReferenceSettings(), egress=_EGRESS)
        assert (await runner.sync_all()).synced == 1
        good = store.reference_view()["codes"]
        hang[0] = True
        assert (await runner.sync_all()).failed == 1  # abandoned at the bound
        assert (await runner.sync_all()).failed == 1  # refused: the abandoned call still runs
        assert len(rig.pools) == 2, "the third pass dialled beside the abandoned call"
        assert store.reference_view()["codes"] == good
    finally:
        rig.release.set()
        await store.close()


def _submit_on_a_thread(gate: CallGate, func: Callable[[], None]) -> threading.Thread:
    """Run ``func`` as aioodbc submits a call, on a thread of its own, and return that thread.

    The gate cancels only a submitted call, never its own jobs (:meth:`CallGate.run`). The stand-in
    future, the thread, has no ``cancelled``, so the call is never read as abandoned."""

    def execute(run: Callable[..., Any], *args: Any) -> threading.Thread:
        worker = threading.Thread(target=run, args=args, daemon=True)
        worker.start()
        return worker

    worker: threading.Thread = gate.submit(execute, func)
    return worker


def test_cancel_running_is_refused_with_nothing_running() -> None:
    """The control: with no call running there is nothing to cancel, and no thread starts."""
    ran: list[str] = []
    assert CallGate().cancel_running(lambda: ran.append("cancel")) is False
    assert ran == []


def test_a_returning_call_waits_for_its_cancel_before_any_job() -> None:
    """The gate itself: the call returns while its cancel is still running, and the job handed to
    it runs only once the cancel has ended."""
    gate = CallGate()
    log: list[str] = []
    entered, leave, cancelling = threading.Event(), threading.Event(), threading.Event()

    def statement() -> None:
        entered.set()
        leave.wait(WAIT)
        log.append("statement:end")

    def cancel() -> None:
        cancelling.set()
        leave.set()
        threading.Event().wait(0.2)
        log.append("cancel:end")

    worker = _submit_on_a_thread(gate, statement)
    assert entered.wait(WAIT)
    assert gate.run_after_running_call(lambda: log.append("job"))
    assert gate.cancel_running(cancel) is True
    worker.join(WAIT)
    assert log == ["statement:end", "cancel:end", "job"], log


async def test_the_cap_holds_until_the_discard_on_a_cursor_with_no_raw_cursor_has_ended(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red at 371cfe9f1bd: the cap's future was a separate no-op handed to the running call, which
    ran as the statement returned, before the fallback's cursor close and connection close, so the
    cap let go while the discard was still to run. Now the cap waits on the close's own future."""
    _serve(monkeypatch, rig, honours_cancel=False)
    # A cursor with no raw pyodbc cursor (an aioodbc that renamed ``_impl``): the close is a task.
    monkeypatch.setattr(database, "raw_cursor", lambda _cur: None)
    abandoned: _Abandoned = {}
    with pytest.raises(ReferenceStatementTimedOut):
        await asyncio.wait_for(
            _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned),
            WAIT,
        )
    (held,) = abandoned.values()
    assert len(held) == 1 and not held[0].done()
    rig.release.set()
    await asyncio.wait_for(held[0], WAIT)
    assert "conn.close" in rig.log, f"the cap let go before the discard had run: {rig.log}"


async def test_the_refusal_says_what_clears_the_cap(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red at 371cfe9f1bd: the refusal named only the call returning and a restart."""
    _serve(monkeypatch, rig, honours_cancel=False)
    abandoned: _Abandoned = {}
    with pytest.raises(ReferenceStatementTimedOut):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    with pytest.raises(ReferenceStatementStillRunning) as refused:
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    text = str(refused.value)
    assert "close" in text and "another login, server or database" in text, text
    assert "restarts" in text, text


@pytest.mark.parametrize("error", [RuntimeError, MemoryError, OSError, KeyboardInterrupt])
def test_a_cancel_thread_that_fails_to_start_leaves_the_count_untouched(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture, error: type[BaseException]
) -> None:
    """Red at 371cfe9f1bd for anything but RuntimeError: the count stayed raised, so the running
    call, as it returned, waited for a cancel that never ran, and the connection wedged. Since
    hold 7264022779 the caller counts nothing, so a failed start leaves the count as it was; every
    failure is logged, and a non-``Exception`` is raised again."""
    gate = CallGate()
    entered, leave = threading.Event(), threading.Event()
    log: list[str] = []

    def statement() -> None:
        entered.set()
        leave.wait(WAIT)
        log.append("statement:end")

    worker = _submit_on_a_thread(gate, statement)
    assert entered.wait(WAIT)
    assert gate.run_after_running_call(lambda: log.append("job"))

    def refuse(_self: threading.Thread) -> None:
        raise error("no thread")

    try:
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "start", refuse)
            if issubclass(error, Exception):
                assert gate.cancel_running(lambda: log.append("cancel")) is False
            else:
                with pytest.raises(error):
                    gate.cancel_running(lambda: log.append("cancel"))
        leave.set()
        worker.join(WAIT)
        assert not worker.is_alive(), "the returning call waited on a cancel that never started"
        assert log == ["statement:end", "job"], log
        assert any(
            "cancel a running call failed" in r.getMessage() and error.__name__ in r.getMessage()
            for r in caplog.records
        ), caplog.records
    finally:
        _unwedge(gate)  # a worker the failure left waiting, so a red arm does not hang the run
        leave.set()
        worker.join(WAIT)


_CANCEL_THREAD = "mefor-odbc-cancel"


@dataclass
class _Running:
    """A call running in a gate on a worker thread, until ``leave`` is set."""

    worker: threading.Thread
    leave: threading.Event


def _start_call(gate: CallGate, log: list[str], name: str = "statement") -> _Running:
    entered, leave = threading.Event(), threading.Event()

    def statement() -> None:
        entered.set()
        leave.wait(WAIT)
        log.append(f"{name}:end")

    worker = _submit_on_a_thread(gate, statement)
    assert entered.wait(WAIT)
    assert gate.run_after_running_call(lambda: log.append(f"{name}:job"))
    return _Running(worker, leave)


def _unwedge(gate: CallGate, *running: _Running) -> None:
    """Free a worker a red arm left waiting on a count that never drops, so it never hangs."""
    with gate._state:
        gate._cancelling = 0
        gate._cancelled.notify_all()
    for r in running:
        r.leave.set()
        r.worker.join(WAIT)


class _StateSpy:
    """Stands in for ``CallGate._state`` around the real lock, which ``_cancelled`` still uses.

    Records which thread takes it, and can make its next exit on one thread raise once, after the
    real lock is released: the shape of an exception that lands just as a ``with`` block ends."""

    def __init__(self, lock: Any) -> None:
        self.lock = lock
        self.takers: list[int] = []
        self.raise_on: int | None = None

    def __enter__(self) -> None:
        self.lock.acquire()
        self.takers.append(threading.get_ident())

    def __exit__(self, *exc: object) -> None:
        self.lock.release()
        if self.raise_on == threading.get_ident():
            self.raise_on = None
            raise RuntimeError("injected as the read's with block ends")


def _spy(gate: CallGate) -> _StateSpy:
    spy = _StateSpy(gate._state)
    gate._state = spy  # type: ignore[assignment]
    return spy


def test_a_cancel_thread_that_dies_before_it_claims_leaves_nothing_to_wait_for(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red at 5c30693a177 (hold 7264022779, case A): ``start()`` returns once the new thread is
    up, and the count was already raised, so a thread that died before it claimed the cancel left
    the running call waiting for good. Now only a thread that claimed counts the cancel."""
    gate = CallGate()
    log: list[str] = []
    running = _start_call(gate, log)
    died: list[threading.Thread] = []
    real_run = threading.Thread.run

    def dying_run(self: threading.Thread) -> None:
        if self.name != _CANCEL_THREAD:
            real_run(self)
            return
        died.append(self)
        raise RuntimeError("the cancel thread dies before its target runs")

    try:
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "run", dying_run)
            m.setattr(threading, "excepthook", lambda _args: None)
            assert gate.cancel_running(lambda: log.append("cancel")) is True
            # ``start()`` returns before the new thread calls ``run``, so wait for it to.
            assert _wait_for(lambda: bool(died)), "the cancel thread never ran"
            died[0].join(WAIT)
            assert not died[0].is_alive()
        running.leave.set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive(), "the call waited on a cancel nobody claimed"
        assert log == ["statement:end", "statement:job"], log
    finally:
        _unwedge(gate, running)


def test_an_exception_after_the_running_read_leaves_nothing_to_wait_for() -> None:
    """Red at 5c30693a177 (hold 7263749208): the count was raised inside the read's ``with``
    block, before the ``try`` that restores it, so an exception as that block ended left it
    raised, and the running call never returned. Now the read counts nothing."""
    gate = CallGate()
    log: list[str] = []
    running = _start_call(gate, log)
    spy = _spy(gate)
    try:
        spy.raise_on = threading.get_ident()
        with pytest.raises(RuntimeError, match="injected"):
            gate.cancel_running(lambda: log.append("cancel"))
        running.leave.set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive(), "the call waited on a cancel that never started"
        assert log == ["statement:end", "statement:job"], log
    finally:
        spy.raise_on = None
        _unwedge(gate, running)


def test_a_late_cancel_thread_never_cancels_the_next_call(monkeypatch: pytest.MonkeyPatch) -> None:
    """Red at 5c30693a177, by the first call never returning: the count was raised before the
    thread ran, so the call waited for it. Now a cancel thread that runs only after its call has
    returned, while the next call runs, finds another call, cancels nothing, and counts nothing."""
    gate = CallGate()
    log: list[str] = []
    first = _start_call(gate, log, "first")
    go = threading.Event()
    held: list[threading.Thread] = []
    real_run = threading.Thread.run

    def late_run(self: threading.Thread) -> None:
        if self.name == _CANCEL_THREAD:
            held.append(self)
            go.wait(2 * WAIT)  # past the first call's join, so a red arm reads one way
        real_run(self)

    second: _Running | None = None
    try:
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "run", late_run)
            assert gate.cancel_running(lambda: log.append("cancel")) is True
            # Until the thread is in the patched ``run``: it looks ``run`` up only once it starts.
            assert _wait_for(lambda: bool(held)), "the cancel thread never ran"
        first.leave.set()
        first.worker.join(WAIT)
        assert not first.worker.is_alive(), "the call waited on a cancel nobody had claimed"
        second = _start_call(gate, log, "second")
        go.set()
        held[0].join(WAIT)
        assert not held[0].is_alive()
        assert "cancel" not in log, f"the late cancel reached the next call: {log}"
        assert gate._cancelling == 0
        second.leave.set()
        second.worker.join(WAIT)
        assert log == ["first:end", "first:job", "second:end", "second:job"], log
    finally:
        go.set()
        _unwedge(gate, first, *([second] if second is not None else []))


def test_a_failed_start_beside_a_claimed_cancel_never_wakes_the_call_early(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Two cancels against one call: one claims and is still running, the other fails to start.
    The call, as it returns, still waits for the claimed one before its job runs. A regression
    control: green at 5c30693a177 too, where each cancel restored only its own count."""
    gate = CallGate()
    log: list[str] = []
    running = _start_call(gate, log)
    in_cancel, end_cancel = threading.Event(), threading.Event()

    def slow_cancel() -> None:
        in_cancel.set()
        end_cancel.wait(WAIT)
        log.append("cancel:end")

    def refuse(_self: threading.Thread) -> None:
        raise RuntimeError("no thread")

    try:
        assert gate.cancel_running(slow_cancel) is True
        assert in_cancel.wait(WAIT)
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "start", refuse)
            assert gate.cancel_running(lambda: log.append("refused")) is False
        running.leave.set()
        assert _wait_for(lambda: "statement:end" in log)
        running.worker.join(0.3)
        assert running.worker.is_alive(), "the call returned under a cancel still running"
        assert log == ["statement:end"], log
        end_cancel.set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive()
        assert log == ["statement:end", "cancel:end", "statement:job"], log
    finally:
        end_cancel.set()
        _unwedge(gate, running)


class _WaitSpy(threading.Condition):
    """``CallGate._cancelled``, saying once a returning call is waiting on it."""

    def __init__(self, lock: Any) -> None:
        super().__init__(lock)
        self.waiting = threading.Event()

    def wait(self, timeout: float | None = None) -> bool:
        self.waiting.set()
        return super().wait(timeout)


def test_a_cancel_issued_while_the_call_already_waits_cancels_nothing() -> None:
    """Red at 5c30693a177: the call still read as running while it waited on its first cancel, so
    a second cancel claimed it and ran ``SQLCancel`` on a statement that had already left the
    driver, and the call waited for that one too. Now a call that has left the driver cannot be
    claimed: the second cancel is refused, never runs, and the call returns once the first ends."""
    gate = CallGate()
    spy = _WaitSpy(gate._state)
    gate._cancelled = spy
    log: list[str] = []
    running = _start_call(gate, log)
    in_first, end_first = threading.Event(), threading.Event()

    def first() -> None:
        in_first.set()
        end_first.wait(WAIT)
        log.append("first:end")

    try:
        assert gate.cancel_running(first) is True
        assert in_first.wait(WAIT)
        running.leave.set()
        assert spy.waiting.wait(WAIT), "the returning call never waited on its claimed cancel"
        assert gate.cancel_running(lambda: log.append("second")) is False
        end_first.set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive()
        assert log == ["statement:end", "first:end", "statement:job"], log
    finally:
        end_first.set()
        _unwedge(gate, running)


def test_two_claimed_cancels_are_both_waited_for() -> None:
    """Two cancels that both claim one call: the call, as it returns, waits for both before its
    job runs, not only for the first to end. A regression control: green at 5c30693a177 too, and
    red on a gate that marked a cancel in flight with a flag instead of counting them."""
    gate = CallGate()
    log: list[str] = []
    running = _start_call(gate, log)
    entered = [threading.Event(), threading.Event()]
    ends = [threading.Event(), threading.Event()]

    def cancel(i: int) -> Callable[[], None]:
        def run() -> None:
            entered[i].set()
            ends[i].wait(WAIT)
            log.append(f"cancel{i}:end")

        return run

    try:
        assert gate.cancel_running(cancel(0)) is True
        assert gate.cancel_running(cancel(1)) is True
        assert entered[0].wait(WAIT) and entered[1].wait(WAIT)
        running.leave.set()
        assert _wait_for(lambda: "statement:end" in log)
        ends[0].set()
        assert _wait_for(lambda: "cancel0:end" in log)
        running.worker.join(0.3)
        assert running.worker.is_alive(), "the call returned under its second cancel"
        ends[1].set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive()
        assert log == ["statement:end", "cancel0:end", "cancel1:end", "statement:job"], log
    finally:
        for end in ends:
            end.set()
        _unwedge(gate, running)


def test_a_submitted_close_is_never_cancelled() -> None:
    """Red at 5c30693a177: a cancel claimed any running call, so one issued while a submitted
    ``close`` freed its handle ran ``SQLCancel`` beside that free. Now a close is never claimed."""
    gate = CallGate()
    log: list[str] = []
    entered, leave = threading.Event(), threading.Event()

    def close() -> None:
        entered.set()
        leave.wait(WAIT)
        log.append("close:end")

    worker = _submit_on_a_thread(gate, close)
    try:
        assert entered.wait(WAIT)
        assert gate.cancel_running(lambda: log.append("cancel")) is False
        leave.set()
        worker.join(WAIT)
        assert not worker.is_alive()
        assert log == ["close:end"], log
    finally:
        leave.set()
        _unwedge(gate)
        worker.join(WAIT)


def test_the_engines_own_job_is_never_cancelled() -> None:
    """Red at 5c30693a177: a cancel read any call as cancellable, so one issued while the gate ran
    its own job, a close or a rollback through :meth:`CallGate.run`, ran beside that job as it
    freed the handle. Now only a call aioodbc submitted can be cancelled."""
    gate = CallGate()
    log: list[str] = []
    entered, leave = threading.Event(), threading.Event()

    def job() -> None:
        entered.set()
        leave.wait(WAIT)
        log.append("job:end")

    worker = threading.Thread(target=gate.run, args=(job,), daemon=True)
    worker.start()
    try:
        assert entered.wait(WAIT)
        assert gate.cancel_running(lambda: log.append("cancel")) is False
        leave.set()
        worker.join(WAIT)
        assert not worker.is_alive()
        assert log == ["job:end"], log
    finally:
        leave.set()
        _unwedge(gate)
        worker.join(WAIT)


def _wait_for(done: Callable[[], bool]) -> bool:
    """Wait, up to :data:`WAIT`, until ``done()`` is true, and say whether it became true."""
    pause = threading.Event()
    for _ in range(int(WAIT / 0.01)):
        if done():
            return True
        pause.wait(0.01)
    return done()


def test_an_interrupt_from_a_failed_start_never_hangs_the_caller(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Red at 5c30693a177: the failure path took ``_state`` again to restore the count, so an
    interrupt that also left that lock held would hang the caller (hold 7264022779, case C). Now
    the caller never takes ``_state`` after its read, the interrupt gets out, and the call
    returns with nothing to wait for."""
    gate = CallGate()
    log: list[str] = []
    running = _start_call(gate, log)
    spy = _spy(gate)
    failed_at: list[int] = []
    outcome: list[BaseException] = []

    def interrupt(_self: threading.Thread) -> None:
        failed_at.append(len(spy.takers))
        raise KeyboardInterrupt

    go = threading.Event()
    me: list[int] = []

    def caller() -> None:
        me.append(threading.get_ident())
        go.wait(WAIT)
        try:
            gate.cancel_running(lambda: log.append("cancel"))
        except BaseException as exc:  # noqa: BLE001 - the outcome under test
            outcome.append(exc)

    calling = threading.Thread(target=caller, daemon=True)
    calling.start()  # before the patch, which refuses every start
    try:
        with monkeypatch.context() as m:
            m.setattr(threading.Thread, "start", interrupt)
            go.set()
            calling.join(WAIT)
        assert not calling.is_alive(), "the caller hung after the failed start"
        assert outcome and isinstance(outcome[0], KeyboardInterrupt), outcome
        assert failed_at, "the start was never reached"
        # Exactly once, its read: zero would mean the spy saw nothing, two a retake.
        assert spy.takers.count(me[0]) == 1, "the caller did not take _state exactly once"
        running.leave.set()
        running.worker.join(WAIT)
        assert not running.worker.is_alive(), "the call waited on a cancel that never started"
        assert log == ["statement:end", "statement:job"], log
    finally:
        go.set()
        _unwedge(gate, running)
        calling.join(WAIT)


class _Interrupt(BaseException):
    """A ``BaseException`` that is not an ``Exception``, as a ``KeyboardInterrupt`` from a thread
    start is, but one asyncio hands back through the task rather than out of the loop."""


async def test_a_base_exception_from_the_cancel_start_still_discards_the_connection(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red at 371cfe9f1bd and 031476b2955: the cancel ran before the close, unguarded, so a
    ``BaseException`` it raised again skipped the discard and the cap's future, and the
    connection was neither closed nor given back. Now the close runs in a ``finally``. Red at
    c36765338d1 on the cap: it was recorded only in the ``TimeoutError`` handler, which the
    ``BaseException`` skipped, so the next sync dialled beside the call still running."""
    _serve(monkeypatch, rig, honours_cancel=False)

    def interrupted(_conn: Any, _cur: Any) -> bool:
        raise _Interrupt

    monkeypatch.setattr(database, "_cancel_running_statement", interrupted)
    abandoned: _Abandoned = {}
    with pytest.raises(_Interrupt):
        await asyncio.wait_for(
            _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned),
            WAIT,
        )
    assert "execute:end" not in rig.log, "the arm is vacuous: the statement had returned"
    assert sum(map(len, abandoned.values())) == 1, "the abandoned call was not held by the cap"
    with pytest.raises(ReferenceStatementStillRunning):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    assert len(rig.pools) == 1, "a sync dialled beside the call still running"
    rig.release.set()
    assert await wait_until(lambda: bool(rig.pools[0].back_closed)), rig.log
    assert rig.pools[0].back_closed == [True], "the connection was not discarded"
    assert "conn.close" in rig.log, rig.log


async def test_an_outside_cancel_once_the_bound_has_fired_still_holds_the_cap(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red at c36765338d1: an outside cancel, such as an engine stop, landing once the deadline
    had fired turned the deadline's ``TimeoutError`` back into a ``CancelledError``, so the
    handler that recorded the cap never ran; the connection was discarded and the cap was not
    held. Here the outside cancel lands as the cancel at the bound is issued."""
    _serve(monkeypatch, rig, honours_cancel=False)
    cancel = database._cancel_running_statement

    def outside_cancel_too(conn: Any, cur: Any) -> bool:
        task = asyncio.current_task()
        assert task is not None
        task.cancel()
        return cancel(conn, cur)

    monkeypatch.setattr(database, "_cancel_running_statement", outside_cancel_too)
    abandoned: _Abandoned = {}
    sync = asyncio.ensure_future(
        _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    )
    await asyncio.wait([sync], timeout=WAIT)
    assert sync.cancelled(), "the outside cancel did not end the sync"
    assert "execute:end" not in rig.log, "the arm is vacuous: the statement had returned"
    assert sum(map(len, abandoned.values())) == 1, "the abandoned call was not held by the cap"
    monkeypatch.setattr(database, "_cancel_running_statement", cancel)
    with pytest.raises(ReferenceStatementStillRunning):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    assert len(rig.pools) == 1, "a sync dialled beside the call still running"
    rig.release.set()
    assert await wait_until(lambda: bool(rig.pools[0].back_closed)), rig.log
    assert rig.pools[0].back_closed == [True], "the connection was not discarded"


async def test_an_outside_cancel_before_the_bound_still_holds_the_cap(
    monkeypatch: pytest.MonkeyPatch, rig: _Rig
) -> None:
    """Red at c598550783c: the cap was recorded only where the deadline had fired, so an outside
    cancel, such as an engine stop or a reload, landing in the statement before the bound left
    the call running on its connection with nothing recorded, and the next sync dialled a second
    pool beside it. Now the cap is keyed on the close job still pending, whatever ended the sync."""
    _serve(monkeypatch, rig, honours_cancel=False)
    abandoned: _Abandoned = {}
    sync = asyncio.ensure_future(
        _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    )
    assert await asyncio.to_thread(rig.started.wait, WAIT), "the statement never started"
    sync.cancel()
    await asyncio.wait([sync], timeout=WAIT)
    assert sync.cancelled(), "the outside cancel did not end the sync"
    assert "execute:end" not in rig.log, "the arm is vacuous: the statement had returned"
    assert "cursor.cancel:start" not in rig.log, "the bound fired: this is not the outside case"
    assert sum(map(len, abandoned.values())) == 1, "the abandoned call was not held by the cap"
    with pytest.raises(ReferenceStatementStillRunning):
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
    assert len(rig.pools) == 1, "a sync dialled a second pool beside the call still running"
    rig.release.set()
    (held,) = abandoned.values()
    await asyncio.wait_for(held[0], WAIT)
    assert await wait_until(lambda: bool(rig.pools[0].back_closed)), rig.log
    assert (
        await _load_database_source(dict(_SETTINGS), _EGRESS, name="codes", abandoned=abandoned)
        == {}
    )
    assert len(rig.pools) == 2
