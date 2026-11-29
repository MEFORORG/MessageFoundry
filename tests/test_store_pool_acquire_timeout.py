# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #1052 (ASVS 13.2.6) — every store pooled-connection borrow is BOUNDED. The two session
writes that follow a committed auth change wait longer on purpose: by a longer, still finite limit
on SQL Server (BACKLOG #3023), without a limit on Postgres (BACKLOG #2283). Both are pinned by name
below.

``[store].connect_timeout`` bounds the login and ``[store].command_timeout`` the statement. Neither
bounds the WAIT for a free pooled connection, and that wait was unbounded at three sites: the SQL
Server store's ``_acquire``, the Postgres store's ``_timed_acquire`` (and the three convenience
reads that bypassed it via ``self._pool.fetch``, which acquires internally with no timeout), and the
throwaway pool a ``DatabaseRef`` reference sync opens. On a first deployment against a server
backend, a pool-exhausted or unresponsive database would block the acquiring task forever with the
queue backing up behind it — unlike the DATABASE connector's borrow, which ``acquire_timeout``
already capped at 30 s.

**These tests need no database.** Both stores are built with ``__new__`` and handed a fake pool, the
existing driverless idiom in ``test_backlog348_cancel_dirty_release.py``. That matters here more than
usual: a local pytest silently skips the SQL Server and Postgres legs, so a bound proved only against
a live server would be a bound nobody local can verify.

The salvage arms are the ones worth reading. A bound that abandons a borrow mid-flight would be a
slow leak of the very resource it protects — the pool marks a connection in-use before handing it
over, so an abandoned borrow leaves a connection nobody holds and nobody can return, permanently
shrinking a pool that is already wedged. ``asyncio.wait_for`` alone cannot avoid that: on expiry it
cancels the borrow, and a cancellation landing in the same loop iteration the borrow resolves
discards the connection. Hence shield-then-cancel-then-salvage.
"""

from __future__ import annotations

import asyncio
import re
import types
from collections.abc import Coroutine
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import StoreSettings
from messagefoundry.redaction import safe_exc
from messagefoundry.store.base import (
    DEFAULT_STORE_ACQUIRE_TIMEOUT,
    StoreAcquireTimeout,
    acquire_pooled,
)
from messagefoundry.store.pool_metrics import AcquireWaitHistogram
from messagefoundry.store.row_seal import SealPager
from messagefoundry.store.store import RevokeResult, no_audit_row

FAST = 0.05  # a timeout short enough to keep the suite quick, long enough not to be flaky


class _Conn:
    def __init__(self, name: str = "conn") -> None:
        self.name = name
        self._conn = types.SimpleNamespace(timeout=None)  # the pyodbc handle SqlServerStore pokes

    @property
    def closed(self) -> bool:
        return self._conn is None


class _HangingPool:
    """A pool whose acquire never returns — an exhausted pool or an unresponsive database."""

    def __init__(self) -> None:
        self.released: list[Any] = []

    async def acquire(self) -> Any:
        await asyncio.Event().wait()

    async def release(self, conn: Any) -> None:
        self.released.append(conn)


class _GatedPool:
    """A pool that hands its connection over only when the test opens the gate, and which honours the
    invariant both real drivers honour (and ``warm_pool_connections`` documents as relied upon): the
    connection is marked IN-USE atomically with being returned. ``checked_out`` is therefore the
    ground truth for "is a connection stranded outside the pool?"."""

    def __init__(self) -> None:
        self.gate = asyncio.Event()
        self.checked_out: list[Any] = []
        self.released: list[Any] = []
        self.conn = _Conn("gated")

    async def acquire(self) -> Any:
        await self.gate.wait()
        self.checked_out.append(self.conn)  # atomic with the return: no await between
        return self.conn

    async def release(self, conn: Any) -> None:
        self.released.append(conn)
        if conn in self.checked_out:
            self.checked_out.remove(conn)


class _ReadyPool:
    def __init__(self) -> None:
        self.released: list[Any] = []
        self.conn = _Conn("ready")

    async def acquire(self) -> Any:
        return self.conn

    async def release(self, conn: Any) -> None:
        self.released.append(conn)


def _sqlserver_store(pool: Any, timeout: float = FAST) -> Any:
    from messagefoundry.store.sqlserver import SqlServerStore

    store = SqlServerStore.__new__(SqlServerStore)
    store._pool = pool
    store._settings = StoreSettings(command_timeout=0, acquire_timeout=timeout)
    store._acquire_wait = AcquireWaitHistogram()
    store.committed_txns = 0
    store.body_copies = 0
    store._seal_pager = SealPager()  # ADR 0217: a revoke builds its outcome on the store's pager
    return store


def _postgres_store(pool: Any, timeout: float = FAST) -> Any:
    from messagefoundry.store.postgres import PostgresStore

    store = PostgresStore.__new__(PostgresStore)
    store._pool = pool
    store._settings = StoreSettings(acquire_timeout=timeout)
    store._acquire_wait = AcquireWaitHistogram()
    store._seal_pager = SealPager()  # ADR 0217: a revoke builds its outcome on the store's pager
    return store


# --- the helper itself -------------------------------------------------------


async def test_acquire_pooled_times_out_rather_than_waiting_forever() -> None:
    pool = _HangingPool()
    with pytest.raises(StoreAcquireTimeout, match="timed out after"):
        await acquire_pooled(pool, timeout=FAST, backend="sqlserver")


async def test_acquire_pooled_timeout_is_an_ordinary_exception_not_an_oserror() -> None:
    """The store's callers all handle ``except Exception``, so this must land there — and it must NOT
    be a ``TimeoutError``, which since 3.11 is an ``OSError`` and would be read as "the network
    moved" by connector-error handling that keys off ``OSError``."""
    assert issubclass(StoreAcquireTimeout, Exception)
    assert not issubclass(StoreAcquireTimeout, OSError)


async def test_acquire_pooled_message_names_the_knob_and_carries_no_phi() -> None:
    pool = _HangingPool()
    with pytest.raises(StoreAcquireTimeout) as caught:
        await acquire_pooled(pool, timeout=FAST, backend="postgres")
    text = str(caught.value)
    assert "postgres" in text and "[store].acquire_timeout" in text
    assert f"{FAST:g}s" in text


async def _settle() -> None:
    """Let any fire-and-forget salvage task run to completion."""
    for _ in range(50):
        await asyncio.sleep(0)


async def test_a_timed_out_borrow_strands_no_connection() -> None:
    """THE invariant, and it is deliberately stated as an outcome rather than a branch: after the
    bound fires, no connection is checked out of the pool. Which arm delivered that — the cancel won
    and nothing was ever handed over, or the borrow won and the salvage returned it — is a race, so
    asserting one branch would be asserting the scheduler."""
    pool = _GatedPool()
    with pytest.raises(StoreAcquireTimeout):
        await acquire_pooled(pool, timeout=FAST, backend="sqlserver")
    pool.gate.set()  # the pool becomes able to serve the borrow only now
    await _settle()
    assert pool.checked_out == [], (
        "a connection was left checked out after the borrow timed out — the bound is leaking the"
        " resource it exists to protect, and on a wedged pool it would leak one per retry"
    )


async def test_a_cancelled_borrow_strands_no_connection() -> None:
    """A shutdown landing mid-borrow takes the same path; otherwise ``stop()`` would strand a slot
    the pool never recovers, and the pool outlives a failover flap."""
    pool = _GatedPool()
    task = asyncio.create_task(acquire_pooled(pool, timeout=FAST * 100, backend="sqlserver"))
    await asyncio.sleep(0)  # let it reach the borrow
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    pool.gate.set()
    await _settle()
    assert pool.checked_out == []


async def test_salvage_returns_a_connection_that_arrived_too_late() -> None:
    """The salvage branch itself, driven directly because the race that reaches it cannot be
    scheduled deterministically. A borrow that RESOLVED before the giving-up cancel landed holds a
    connection the pool has already marked in-use — nobody else can ever return it."""
    from messagefoundry.store.base import _salvage_late_borrow

    pool = _GatedPool()
    borrow: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    pool.checked_out.append(pool.conn)  # the pool marked it in-use as it handed it over
    borrow.set_result(pool.conn)

    _salvage_late_borrow(pool, "sqlserver", borrow)
    await _settle()
    assert pool.released == [pool.conn] and pool.checked_out == []


async def test_salvage_holds_its_release_task_until_the_task_finishes() -> None:
    """RUF006 (BACKLOG #1093). The event loop references a task only weakly, so a release task
    nobody holds could be collected mid-flight and strand the connection this path exists to return.
    Pinned at the reference, because the collection itself cannot be scheduled deterministically."""
    from messagefoundry.store.base import _LATE_RELEASES, _salvage_late_borrow

    class _SlowReleasePool(_GatedPool):
        """Release suspends until the test lets it finish, so 'mid-flight' is a real state."""

        def __init__(self) -> None:
            super().__init__()
            self.release_gate = asyncio.Event()

        async def release(self, conn: Any) -> None:
            await self.release_gate.wait()
            await super().release(conn)

    pool = _SlowReleasePool()
    borrow: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    pool.checked_out.append(pool.conn)
    borrow.set_result(pool.conn)

    before = set(_LATE_RELEASES)
    _salvage_late_borrow(pool, "sqlserver", borrow)
    await _settle()  # the release has started and is now suspended on the gate
    in_flight = _LATE_RELEASES - before
    assert len(in_flight) == 1, "the release task must be strongly held while it is suspended"
    assert pool.released == []
    pool.release_gate.set()
    await _settle()
    assert not (_LATE_RELEASES & in_flight), "a finished release must not be held forever"
    assert pool.released == [pool.conn]


async def test_salvage_does_nothing_when_the_cancel_won() -> None:
    """The other branch: no connection was handed over, so there is nothing to return and a release
    would be a double-release against the driver."""
    from messagefoundry.store.base import _salvage_late_borrow

    pool = _GatedPool()
    borrow: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    borrow.cancel()
    await asyncio.sleep(0)

    _salvage_late_borrow(pool, "sqlserver", borrow)
    await _settle()
    assert pool.released == []


async def test_salvage_swallows_a_release_failure() -> None:
    """It runs on the loop's callback path with no caller left to inform, so it must never raise."""
    from messagefoundry.store.base import _salvage_late_borrow

    class _BadPool(_GatedPool):
        async def release(self, conn: Any) -> None:
            raise RuntimeError("driver blew up on release")

    pool = _BadPool()
    borrow: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
    borrow.set_result(pool.conn)
    _salvage_late_borrow(pool, "sqlserver", borrow)
    await _settle()  # no unhandled exception escapes


#: How many event-loop turns a borrow from a ready pool may take. Measured 2026-11-06 on 3.14: it
#: finishes in 4: the task's first step, the borrow task, the shield's callback, and the wake of
#: the waiting task.
#: A path that waits on a timer cannot finish inside them while they take microseconds, as they do
#: idle: 20 turns read 37 to 69 us on 2026-11-06 on Windows. Under contention they can span far
#: longer: beside a GIL-holding thread at ``sys.setswitchinterval(0.1)`` the same 20 turns read
#: 0.435 to 0.869 s, and a timer shorter than that span can come due within them. So on a loaded
#: runner this catches only a wait longer than the turns took, not every wait.
_HEALTHY_BORROW_TURNS = 20


class _SlowReadyPool(_ReadyPool):
    """Hands its connection over after a timer: the shape of a path that waits one out. An hour,
    so that no stall the turn budget could span brings it due on a loaded runner."""

    async def acquire(self) -> Any:
        await asyncio.sleep(3600)
        return self.conn


#: How long the cleanup may wait for a cancelled borrow to unwind, in wall seconds. A bound on a
#: hang, not a timing: ``acquire_pooled`` cancels its inner borrow and re-raises, leaving the salvage
#: to a callback, so the unwind takes a few turns. A regression that awaited the salvage instead
#: would wait out ``_SlowReadyPool``'s hour, and this turns that into a failure.
_UNWIND_SECONDS = 10.0


async def _finished_within_turns(work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any] | None:
    """``work`` as a task, if it finished within ``_HEALTHY_BORROW_TURNS`` loop turns; otherwise
    ``None``, with the task cancelled and waited for, for at most ``_UNWIND_SECONDS``, and a failure
    if it is still unwinding then. ``asyncio.wait`` rather than an await, so a cancellation aimed at
    the test itself still propagates; that path cancels the task too, and re-raises what it caught
    rather than a failure of its own. A pool's own inner acquire is cancelled by ``acquire_pooled``
    but not awaited here, so it finishes on a later turn of this loop."""
    task = asyncio.create_task(work)
    try:
        for _ in range(_HEALTHY_BORROW_TURNS):
            if task.done():
                return task
            await asyncio.sleep(0)
        if task.done():
            return task
    except BaseException:
        task.cancel()
        await asyncio.wait({task}, timeout=_UNWIND_SECONDS)
        raise
    task.cancel()
    await asyncio.wait({task}, timeout=_UNWIND_SECONDS)
    if not task.done():
        pytest.fail(
            f"a cancelled borrow was still unwinding after {_UNWIND_SECONDS}s -- its cancel path "
            "waits on something, the late borrow's salvage or a release, instead of returning"
        )
    if not task.cancelled() and task.exception() is not None:
        # It ended another way during the unwind; surface that rather than the turn count.
        task.result()
    return None


async def _borrow_within_turns(pool: Any) -> asyncio.Task[Any] | None:
    """The borrow, if it finished within ``_HEALTHY_BORROW_TURNS`` loop turns at the shipped timeout,
    as :func:`_finished_within_turns` gives it."""
    return await _finished_within_turns(
        acquire_pooled(pool, timeout=DEFAULT_STORE_ACQUIRE_TIMEOUT, backend="sqlserver")
    )


async def _store_call_within_turns(work: Coroutine[Any, Any, Any]) -> asyncio.Task[Any]:
    """A store call over a ready pool, which must finish within ``_HEALTHY_BORROW_TURNS`` turns.

    **For the tests that read what a healthy borrow leaves behind, not how fast it is (BACKLOG
    #3456).** They built their store at ``FAST``, so a runner that held the loop off the core for
    0.05 s let the timer win over a ready pool, the same race :func:`test_a_healthy_borrow_is_unaffected`
    describes. Built at ``DEFAULT_STORE_ACQUIRE_TIMEOUT`` instead, the timer cannot come due, and the
    turn budget keeps a regression to a waiting borrow a quick failure rather than a 30 s hang.
    Measured 2026-11-06 on Windows, Python 3.14, ten runs of each of the four tests that use this:
    each store call finished within 4 turns; beside a spinning thread at
    ``sys.setswitchinterval(0.1)`` the old shape raised StoreAcquireTimeout in 40 of 40 runs and this
    one passed 40 of 40; idle, both passed 40 of 40."""
    task = await _finished_within_turns(work)
    assert task is not None, (
        f"a store call over a ready pool was still waiting after {_HEALTHY_BORROW_TURNS} turns"
    )
    return task


async def test_a_healthy_borrow_is_unaffected() -> None:
    """Positive control: the bound must not change the ordinary path.

    **Counted in loop turns, at the shipped timeout, not raced against a 0.05 s timer (BACKLOG
    #3130, #3456).** The timer and the borrow share the loop, so a runner that kept the loop off
    the core for 0.05 s after arming the timer let it come due before the borrow's result reached
    the waiting task, and the timer won: windows-2022 on 2026-10-06 and windows-2025 on 2026-10-12
    raised StoreAcquireTimeout from a pool that was never empty. A GIL-holding neighbour thread
    does the same here on demand: measured 2026-11-06 on Windows, Python 3.14, with a spinning
    thread and ``sys.setswitchinterval(0.1)``, the old shape failed 49 of 50 runs and this one 0
    of 50; idle, both passed 50 of 50. What this asks instead is that a ready connection comes back
    within a few turns, unreleased. Idle, a path that waits out a timer cannot do that; on a loaded
    runner it can if the timer is shorter than the turns took (``_HEALTHY_BORROW_TURNS`` gives the
    span), so this catches a long wait everywhere and a short one only on a quiet runner. The
    control arm shows the discrimination on this loop: a borrow behind an hour-long timer is still
    waiting after the same turns."""
    control = await _borrow_within_turns(_SlowReadyPool())
    if control is not None:
        if control.cancelled():
            ended = "cancelled"
        elif control.exception() is not None:
            ended = f"raised {control.exception()!r}"
        else:
            ended = f"returned {control.result()!r}"
        pytest.fail(
            f"a borrow behind an hour-long timer finished inside the turn budget ({ended}) -- either "
            "it no longer discriminates or the helper ended the borrow early"
        )
    pool = _ReadyPool()
    borrow = await _borrow_within_turns(pool)
    assert borrow is not None, (
        f"a borrow from a ready pool was still waiting after {_HEALTHY_BORROW_TURNS} turns"
    )
    assert borrow.result() is pool.conn
    await _settle()  # a release the helper scheduled on its success path would run here
    assert pool.released == []  # the CALLER releases, not the helper


# --- the two store backends --------------------------------------------------


async def test_sqlserver_store_acquire_is_bounded() -> None:
    store = _sqlserver_store(_HangingPool())
    with pytest.raises(StoreAcquireTimeout):
        async with store._acquire():
            pytest.fail("the body must never run on a wedged pool")


async def test_sqlserver_clamped_borrow_points_to_the_cluster_paragraph() -> None:
    """BACKLOG #5064: a borrow cut at the cluster clamp advises one fixed text, pointing to the
    docs/CONFIGURATION.md [cluster] paragraph that says which setting sets each clamp, since
    raising ``[store].acquire_timeout`` would not lengthen it and no one setting sets every clamp.
    Driven through a real clamped statement, so the store's 1 s floor sets the rendered limit."""
    from messagefoundry.store.sqlserver import CLAMPED_BORROW_ADVICE

    store = _sqlserver_store(_HangingPool(), timeout=30.0)
    with pytest.raises(StoreAcquireTimeout) as clamped:
        await store._execute_clamped("UPDATE nodes SET status = ?", ("x",), timeout_clamp=0.2)
    message = str(clamped.value)
    assert " after 1s " in message, message
    assert message.endswith(f"; retune with {CLAMPED_BORROW_ADVICE}"), message
    assert "[store].acquire_timeout" not in message
    assert "docs/CONFIGURATION.md [cluster]" in CLAMPED_BORROW_ADVICE
    # A logged error passes through safe_exc, whose default limit must keep the whole message. The
    # worst case renders the limit in the most characters ``:g`` uses for a finite value of at least
    # the 1 s floor, 12 for a three-digit exponent, so render the message at that limit too.
    worst = StoreAcquireTimeout(message.replace(" after 1s ", f" after {1.23456789e100:g}s "))
    assert len(str(worst)) == len(message) + len(f"{1.23456789e100:g}") - 1
    assert safe_exc(worst) == f"StoreAcquireTimeout: {worst}", safe_exc(worst)
    assert safe_exc(clamped.value) == f"StoreAcquireTimeout: {message}", safe_exc(clamped.value)
    # A tie advises the same text: raising [store].acquire_timeout alone would not lengthen it.
    store = _sqlserver_store(_HangingPool(), timeout=FAST)
    with pytest.raises(StoreAcquireTimeout) as tie:
        async with store._acquire_clamped(FAST):
            pytest.fail("the body must never run on a wedged pool")
    assert str(tie.value).endswith(CLAMPED_BORROW_ADVICE), str(tie.value)
    store = _sqlserver_store(_HangingPool(), timeout=FAST)
    with pytest.raises(StoreAcquireTimeout, match=r"retune with \[store\]\.acquire_timeout$"):
        async with store._acquire_clamped(5.0):
            pytest.fail("the body must never run on a wedged pool")


def test_the_clamped_borrow_advice_points_to_a_paragraph_that_exists() -> None:
    """BACKLOG #5064: the paragraph the advice points to is under [cluster] in
    docs/CONFIGURATION.md, and names each bound a clamped borrow can be cut at."""
    from messagefoundry.store.sqlserver import CLAMPED_BORROW_ADVICE

    doc = (Path(__file__).resolve().parent.parent / "docs" / "CONFIGURATION.md").read_text(
        encoding="utf-8"
    )
    start = doc.index("### `[cluster]`")
    section = doc[start : doc.index("\n### ", start + 1)]
    heading = "**Which setting sets a clamped SQL Server borrow's bound.**"
    assert heading in section
    paragraph = section[section.index(heading) : section.index("#### `[cluster.vip]`")]
    for term in (
        "lease_renew_timeout_seconds",
        "leader_fence_timeout_seconds",
        "half the paused-read budget",
        "1 s floor",
        "fixed 2 s",
    ):
        assert term in paragraph, term
    # The paragraph quotes the message's ending exactly.
    assert f"`retune with {CLAMPED_BORROW_ADVICE}`" in paragraph
    # The paragraph's "fixed 2 s" is stop()'s bound, which no setting changes.
    from messagefoundry.pipeline.cluster import STOP_WRITE_TIMEOUT_SECONDS

    assert STOP_WRITE_TIMEOUT_SECONDS == 2.0


async def test_postgres_store_acquire_is_bounded() -> None:
    store = _postgres_store(_HangingPool())
    with pytest.raises(StoreAcquireTimeout):
        async with store._timed_acquire():
            pytest.fail("the body must never run on a wedged pool")


@pytest.mark.parametrize("method", ["_fetchall", "_fetchone", "_execute"])
async def test_postgres_convenience_reads_are_bounded_too(method: str) -> None:
    """These called ``self._pool.fetch/fetchrow/execute``, each of which acquires internally with NO
    timeout (asyncpg 0.31.0 ``pool.py:613-634``). Bounding only ``_timed_acquire`` would have left
    the class of defect open on this backend while looking closed."""
    store = _postgres_store(_HangingPool())
    with pytest.raises(StoreAcquireTimeout):
        await getattr(store, method)("SELECT 1")


class _SessionConn(_Conn):
    """The connection the busy pool hands over once freed: records each statement, answers a
    session-row read with one live unsealed row, and reports two rows changed (BACKLOG #2592 made
    both writes read and rewrite inside a transaction)."""

    def __init__(self, statements: list[str]) -> None:
        super().__init__("busy")
        self._statements = statements

    def transaction(self) -> Any:
        from contextlib import asynccontextmanager

        @asynccontextmanager
        async def _txn() -> Any:
            yield

        return _txn()

    async def execute(self, sql: str, *args: Any) -> str:
        self._statements.append(sql)
        return "UPDATE 2"

    async def fetchrow(self, sql: str, *args: Any) -> Any:
        self._statements.append(sql)
        if not sql.startswith("SELECT * FROM sessions"):
            return None
        return {
            "token_hash": "a" * 64,
            "user_id": "u",
            "created_at": 1.0,
            "expires_at": 9e9,
            "last_used_at": 1.0,
            "revoked_at": None,
            "client": None,
            "user_epoch": 0,
            "global_epoch": 0,
            "seal": "",
        }


class _BusyPool(_GatedPool):
    """A saturated pool: every borrow waits until the test frees a connection."""

    def __init__(self) -> None:
        super().__init__()
        self.statements: list[str] = []
        self.conn = _SessionConn(self.statements)


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("revoke_user_sessions", RevokeResult(2, kept=False, ended_kept=False)),
        ("rotate_session", True),
    ],
)
async def test_postgres_post_commit_session_writes_wait_out_a_busy_pool(
    name: str, expected: object
) -> None:
    """BACKLOG #2283: these two run after their caller's own write has committed -- a reset
    password, a disabled account, a completed factor ceremony -- and nothing retries them. On the
    bounded borrow a busy pool made them raise, leaving that account's other sessions live, or the
    old token elevated and unrotated. They wait for a connection instead and finish once the pool
    frees. The control proves the stand-in does time a bounded borrow out."""
    pool = _BusyPool()
    store = _postgres_store(pool)
    store._row_sealer = None  # keyless: the re-key rewrites the row with an empty seal
    with pytest.raises(StoreAcquireTimeout):
        await store._execute("UPDATE sessions SET revoked_at=$1", 1.0)

    calls = {
        "revoke_user_sessions": lambda: store.revoke_user_sessions(
            "u", now=1.0, audit=no_audit_row
        ),
        "rotate_session": lambda: store.rotate_session("a" * 64, new_token_hash="b" * 64),
    }
    task = asyncio.create_task(calls[name]())
    await asyncio.sleep(FAST * 4)  # well past the acquire timeout
    assert not task.done(), f"{name} gave up on a busy pool after its caller's write committed"
    pool.gate.set()
    assert await asyncio.wait_for(task, timeout=5) == expected
    assert any(s.startswith("UPDATE sessions") for s in pool.statements), pool.statements
    if name == "rotate_session":
        # The rotation's lineage link (vault BACKLOG #3028) follows its re-key on the same borrow:
        # the stand-in pool hands out one connection, and it recorded both statements.
        assert pool.statements[-1].startswith("INSERT INTO session_lineage"), pool.statements


class _MssqlSessionCursor:
    """The cursor the busy SQL Server pool's connection hands out: answers the session row read
    with one live unsealed row and the re-key's ``OUTPUT`` with one row."""

    def __init__(self, statements: list[str]) -> None:
        self._statements = statements
        self._last = ""
        self.description: list[tuple[str]] = []

    async def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        self._statements.append(sql)
        self._last = sql
        if sql.startswith("SELECT * FROM sessions"):
            self.description = [
                (c,)
                for c in (
                    "token_hash",
                    "user_id",
                    "created_at",
                    "expires_at",
                    "last_used_at",
                    "revoked_at",
                    "client",
                    "user_epoch",
                    "global_epoch",
                    "seal",
                )
            ]

    async def fetchall(self) -> list[Any]:
        if self._last.startswith("SELECT * FROM sessions"):
            return [("a" * 64, "u", 1.0, 9e9, 1.0, None, None, 0, 0, "")]
        return [("b" * 64,), ("c" * 64,)]

    async def close(self) -> None:
        return None


class _MssqlSessionConn(_Conn):
    def __init__(self, statements: list[str]) -> None:
        super().__init__("busy")
        self._statements = statements

    async def cursor(self) -> _MssqlSessionCursor:
        return _MssqlSessionCursor(self._statements)

    async def commit(self) -> None:
        return None

    async def rollback(self) -> None:
        return None


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("revoke_user_sessions", RevokeResult(2, kept=False, ended_kept=False)),
        ("rotate_session", True),
    ],
)
async def test_sqlserver_post_commit_session_writes_wait_out_a_busy_pool(
    name: str, expected: object, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #3023: the SQL Server half of the Postgres test above. Both writes borrow through
    ``_acquire_after_commit``, so a busy pool that frees within the longer limit delays them rather
    than failing them after their caller's change committed. The factor is raised here so the
    timing has room; the next test proves the real limit. The control proves the stand-in does time
    an ordinary borrow out, and the release proves the post-commit borrow still goes back to the
    pool."""
    from messagefoundry.store import sqlserver

    monkeypatch.setattr(sqlserver, "_AFTER_COMMIT_ACQUIRE_FACTOR", 100)
    pool = _BusyPool()
    pool.conn = _MssqlSessionConn(pool.statements)
    store = _sqlserver_store(pool)
    store._row_sealer = None  # keyless: the re-key rewrites the row with an empty seal
    with pytest.raises(StoreAcquireTimeout):
        async with store._acquire():
            pytest.fail("the bounded borrow must time out on a busy pool")

    async def bump(cur: Any, user_id: str, _outcome: Any) -> None:
        # The sealed epoch write needs a users row this stand-in cannot serve; it runs live in CI.
        pool.statements.append("raise the epoch")

    store._bump_session_epoch = bump
    calls = {
        "revoke_user_sessions": lambda: store.revoke_user_sessions(
            "u", now=1.0, audit=no_audit_row
        ),
        "rotate_session": lambda: store.rotate_session("a" * 64, new_token_hash="b" * 64),
    }
    task = asyncio.create_task(calls[name]())
    await asyncio.sleep(FAST * 4)  # well past the acquire timeout
    assert not task.done(), f"{name} gave up on a busy pool after its caller's write committed"
    pool.gate.set()
    assert await asyncio.wait_for(task, timeout=5) == expected
    assert any(s.startswith("UPDATE sessions") for s in pool.statements), pool.statements
    if name == "rotate_session":
        # The rotation's lineage link (vault BACKLOG #3028) follows its re-key in the same
        # transaction, on the same post-commit borrow, as in the Postgres twin above.
        assert pool.statements[-1].startswith("INSERT INTO session_lineage"), pool.statements
    else:
        assert pool.statements[-1].startswith("UPDATE sessions"), pool.statements
    assert pool.released == [pool.conn] and pool.checked_out == []
    assert store._acquire_wait.summary().count == 1, "the post-commit wait left the histogram"


def _post_commit_call(store: Any, name: str) -> Any:
    if name == "revoke_user_sessions":
        return store.revoke_user_sessions("u", now=1.0, audit=no_audit_row)
    return store.rotate_session("a" * 64, new_token_hash="b" * 64)


@pytest.mark.parametrize("name", ["revoke_user_sessions", "rotate_session"])
async def test_sqlserver_post_commit_session_writes_are_still_bounded(name: str) -> None:
    """BACKLOG #3023, PR 2350 repair. RED when: the post-commit borrow waits without a limit (a hung
    pool then hangs the write until the outer ``wait_for`` fails the test), or it gives up at the
    ordinary limit.

    A wedged pool must surface as ``StoreAcquireTimeout`` within ``_AFTER_COMMIT_ACQUIRE_FACTOR``
    times ``acquire_timeout``, so a rotation reaches its fail-closed branch. ``_sqlserver_store``
    sets ``command_timeout=0``, the setting that lifts the statement limit, so this also proves that
    setting leaves the acquire wait bounded."""
    from messagefoundry.store.sqlserver import _AFTER_COMMIT_ACQUIRE_FACTOR

    store = _sqlserver_store(_HangingPool())
    assert store._settings.command_timeout == 0
    bound = FAST * _AFTER_COMMIT_ACQUIRE_FACTOR
    loop = asyncio.get_running_loop()
    t0 = loop.time()
    with pytest.raises(StoreAcquireTimeout):
        await asyncio.wait_for(_post_commit_call(store, name), timeout=bound + 5)
    elapsed = loop.time() - t0
    assert elapsed >= bound * 0.9, (
        f"{name} gave up at {elapsed:.3f}s, before its {bound:.3f}s limit"
    )
    assert bound >= FAST * 1.5, "the post-commit limit is no longer than an ordinary borrow's"
    assert elapsed < bound + 2, f"{name} took {elapsed:.3f}s against a {bound:.3f}s limit"


def test_sqlserver_post_commit_limit_is_longer_and_inside_the_request_deadline() -> None:
    """RED when: the factor makes the post-commit limit no longer than an ordinary borrow's, or so
    long that at the defaults the API's request deadline cancels the wait first. A cancellation
    skips the rotation's fail-closed branch, so the limit must leave the request room to answer."""
    from messagefoundry.api.request_timeout import DEFAULT_REQUEST_TIMEOUT_SECONDS
    from messagefoundry.store.sqlserver import _AFTER_COMMIT_ACQUIRE_FACTOR

    assert _AFTER_COMMIT_ACQUIRE_FACTOR > 1
    limit = StoreSettings().acquire_timeout * _AFTER_COMMIT_ACQUIRE_FACTOR
    assert limit <= DEFAULT_REQUEST_TIMEOUT_SECONDS / 2, f"{limit}s leaves the request no room"


async def test_sqlserver_post_commit_borrow_keeps_the_cancellation_quarantine() -> None:
    """ADR 0159 on the post-commit borrow: a cancellation mid-body still quarantines the connection
    before it is released, so it is never lent again with its transaction open."""
    pool = _ReadyPool()
    store = _sqlserver_store(pool, timeout=DEFAULT_STORE_ACQUIRE_TIMEOUT)
    order: list[str] = []

    async def quarantine(conn: Any) -> None:
        order.append(f"quarantine {pool.released!r}")

    store._release_dirty = quarantine

    async def cancelled_mid_body() -> None:
        async with store._acquire_after_commit() as conn:
            assert conn is pool.conn
            raise asyncio.CancelledError

    task = await _store_call_within_turns(cancelled_mid_body())
    if not task.cancelled():
        task.result()  # an ordinary failure in the body surfaces as itself
        pytest.fail("the body's CancelledError did not propagate out of the borrow")
    assert order == ["quarantine []"], "the cancelled connection was released before quarantine"
    assert pool.released == [pool.conn]


async def test_sqlserver_store_releases_a_healthy_borrow() -> None:
    """Positive control for the acquire/release restructure: the connection still goes back."""
    pool = _ReadyPool()
    store = _sqlserver_store(pool, timeout=DEFAULT_STORE_ACQUIRE_TIMEOUT)

    async def borrow_and_return() -> None:
        async with store._acquire() as conn:
            assert conn is pool.conn

    (await _store_call_within_turns(borrow_and_return())).result()
    assert pool.released == [pool.conn]


async def test_postgres_store_releases_a_healthy_borrow() -> None:
    pool = _ReadyPool()
    store = _postgres_store(pool, timeout=DEFAULT_STORE_ACQUIRE_TIMEOUT)

    async def borrow_and_return() -> None:
        async with store._timed_acquire() as conn:
            assert conn is pool.conn

    (await _store_call_within_turns(borrow_and_return())).result()
    assert pool.released == [pool.conn]


async def test_postgres_convenience_reads_stay_out_of_the_worker_acquire_wait_curve() -> None:
    """``record=False``: a low-frequency status poll must not pollute the B11 pool-wait signal the
    connection-scale harness reads."""

    class _P(_ReadyPool):
        async def acquire(self) -> Any:
            return _RowConn()

    class _RowConn:
        async def fetch(self, sql: str, *params: Any) -> list[Any]:
            return []

    store = _postgres_store(_P(), timeout=DEFAULT_STORE_ACQUIRE_TIMEOUT)
    (await _store_call_within_turns(store._fetchall("SELECT 1"))).result()
    assert store._acquire_wait.summary().count == 0

    async def worker_borrow() -> None:
        async with store._timed_acquire():
            pass

    (await _store_call_within_turns(worker_borrow())).result()
    assert store._acquire_wait.summary().count == 1  # the worker path IS still recorded


# --- the coverage boundary, pinned so the docs claim cannot rot --------------


_REPO = Path(__file__).resolve().parents[1]

# A borrow that happens INSIDE asyncpg rather than through the bounded helper: `pool.fetch` and its
# siblings each do `async with self.acquire()` (0.31.0 `pool.py:613-634`), and a bare
# `self._pool.acquire()` is the same thing spelled out.
#
# The `await`/`async with` prefix is load-bearing, not decoration: without it the scan also matched two
# DOCSTRING mentions of `self._pool.acquire()` / `self._pool.fetch(...)` inside `_timed_acquire` and
# reported 40 where there are 38. That is the instrument answering "does this text appear?" instead of
# "is a connection borrowed here?" — adjacent questions with different answers.
#
# An `acquire(timeout=...)` is NOT counted: it is the bounded borrow, and asyncpg 0.31.0 also gives
# that timeout to the shielded release by default (`pool.py:932`). `timeout=None` IS counted: it is
# the unbounded borrow spelled out. The coordinator's start-up DDL borrows the bounded way since
# BACKLOG #2523, and counting it would report a bounded site as unbounded.
_UNBOUNDED_BORROW = re.compile(
    r"(?:await|async with) self\._pool\."
    r"(?:(?:fetch|fetchrow|fetchval|execute|executemany)\(|acquire\((?!timeout=(?!None\b)))"
)


def _unbounded_borrow_sites(relpath: str) -> list[str]:
    src = (_REPO / relpath).read_text(encoding="utf-8").splitlines()
    return [
        f"{relpath}:{n}: {line.strip()}"
        for n, line in enumerate(src, 1)
        if _UNBOUNDED_BORROW.search(line)
    ]


def test_sqlserver_acquire_really_is_the_sole_borrow_site() -> None:
    """The SQL Server claim in docs/CONNECTIONS.md rests on ``_borrow`` being the ONLY place that
    borrows, through the bounded ``acquire_pooled``. Anything else touching ``self._pool`` must be
    lifecycle, metrics or the paired release; a new borrow added elsewhere would silently reopen
    BACKLOG #1052 on that backend. Reports the offending LINES, not a count. Which callers may
    borrow without the bound is the next test's pin."""
    allowed = re.compile(r"self\._pool\.(close|wait_closed|maxsize|size|freesize|release)\b")
    src = (_REPO / "messagefoundry/store/sqlserver.py").read_text(encoding="utf-8")
    stray = [
        f"sqlserver.py:{n}: {line.strip()}"
        for n, line in enumerate(src.splitlines(), 1)
        if "self._pool." in line and not allowed.search(line)
    ]
    assert stray == [], (
        "a new SQL Server pool borrow appeared outside _borrow, so it is no longer the sole"
        " chokepoint the docs claim it is:\n" + "\n".join(stray)
    )


def test_postgres_borrows_outside_the_bounded_helper_are_pinned() -> None:
    """The counterpart, and the reason the docs' coverage note is written as a SCOPE rather than a
    completeness claim: on Postgres the bounded helper is not the only way a connection is borrowed,
    so "the pool acquire is bounded" would be a claim wider than the code supports.

    The boundary is a MEASUREMENT with a date rather than a sentence somebody wrote once: this fails
    if the population moves in EITHER direction. A drop means borrows were brought inside the helper
    — shrink the expectation and widen the CONNECTIONS.md scope note in the same commit. A rise means
    a new bypass landed and the note is now too generous."""
    store_sites = _unbounded_borrow_sites("messagefoundry/store/postgres.py")
    cluster_sites = _unbounded_borrow_sites("messagefoundry/pipeline/cluster.py")
    # 38 on 2026-08-10; 37 on 2026-09-18, when the connection-event writer moved inside the helper
    # (BACKLOG #1731). The CONNECTIONS.md note says "at least", so that drop left it true as written.
    # 36 on 2026-09-27, when `purge_expired_sessions` moved inside the helper (BACKLOG #2096 gave it
    # an idle-window variant, and both variants now borrow through `_timed_acquire(record=False)`).
    # The CONNECTIONS.md note still says "at least", so this drop also leaves it true as written.
    # Cluster 10 -> 9 on 2026-09-30: stop()'s `left` tombstone moved to cluster._execute_within, which
    # borrows through `pool.acquire(timeout=...)` (BACKLOG #1987). That note is about the store's
    # helper and does not describe the coordinator, so it needed no change.
    # Cluster 9 -> 10 on 2026-09-30: the stepdown pause reads the lease row's owner each tick until a
    # successor holds it (BACKLOG #1986). It is a `fetchrow` carrying the same per-statement timeout
    # as the claim beside it, and like that claim it borrows inside asyncpg.
    # Cluster 10 -> 0 on 2026-10-01: every coordinator statement borrows through
    # cluster._call_within's `pool.acquire(timeout=...)`, and the start-up DDL through its own bounded
    # acquire (BACKLOG #2523). The store's count is the positive control: the scan still finds borrows.
    # Store 36 -> 34 on 2026-10-05: `rotate_session` and `revoke_user_sessions` moved inside the
    # helper (BACKLOG #2283). Each needs its rowcount, which is why it called `self._pool.execute`:
    # `_execute` discarded asyncpg's status tag. `_execute` now returns the count, and both call it.
    # The CONNECTIONS.md note still says "at least", so this drop also leaves it true as written.
    # Store 34 -> 35 later on 2026-10-05, and on purpose: both moved back out, into ONE helper,
    # `_execute_after_commit` (BACKLOG #2283). Each runs after its caller's own write has committed
    # (a reset password, a disable, a completed factor ceremony), and nothing retries it, so on the
    # bounded borrow a busy pool left that account's sessions live or its old token unrotated.
    # The helper keeps the count; its docstring gives the reasoning.
    # Still 35 on 2026-10-11: BACKLOG #2592 turned that helper into `_after_commit_txn`, one
    # unbounded `self._pool.acquire()` in place of its one `self._pool.execute`.
    # Store 35 -> 33 on 2026-10-12, a drop: BACKLOG #2592 moved the two passkey deletes, which
    # borrowed with `self._pool.execute`, into a transaction on the bounded `_timed_acquire`, so
    # each re-seals its account in the same transaction.
    # Store 33 -> 32 on 2026-10-14, a drop: BACKLOG #2592 moved `decide_pending_approval`'s audit-free
    # UPDATE, which borrowed with `self._pool.execute`, into a transaction on the bounded
    # `_timed_acquire`, so the move reads the row and checks its seal before it writes.
    # Store 32 -> 28 on 2026-10-16, a drop: vault BACKLOG #3217 moved the four operator alert
    # mutations (ack, resolve, suspend, resume), which borrowed with `self._pool.execute`, into
    # `_alert_write`, a transaction on the bounded `_timed_acquire`, so each commits its audit row
    # with its change. The CONNECTIONS.md note still says "at least", so this drop also leaves it
    # true as written.
    # Store 28 -> 25 on 2026-11-29, a drop: BACKLOG #5733 moved `purge_reference_snapshots`' DELETE
    # and UPDATE, which each borrowed with `self._pool.execute`, into one transaction per set on the
    # bounded `_timed_acquire`, and its candidate read from `self._pool.fetch` to `_fetchall`.
    assert (len(store_sites), len(cluster_sites)) == (25, 0), (
        "the measured population of pool borrows OUTSIDE the bounded helper moved from 25 (store)"
        " + 0 (cluster), measured 2026-11-29. Re-read the CONNECTIONS.md scope note before changing"
        " this number. Sites scanned:\n" + "\n".join(store_sites + cluster_sites)
    )


def test_postgres_unbounded_post_commit_helper_has_exactly_its_two_callers() -> None:
    """``_after_commit_txn`` is ONE pinned site in the census above, however many methods use it,
    and the offline placeholder tests stub it out. So a third session write moved onto it would
    pass both. This pins its callers by name (BACKLOG #2283). It was ``_execute_after_commit``, one
    statement, until BACKLOG #2592 made each of the two writes a transaction."""
    import ast

    tree = ast.parse((_REPO / "messagefoundry/store/postgres.py").read_text(encoding="utf-8"))
    callers = sorted(
        fn.name
        for fn in ast.walk(tree)
        if isinstance(fn, ast.AsyncFunctionDef | ast.FunctionDef)
        for node in ast.walk(fn)
        if isinstance(node, ast.Attribute) and node.attr == "_after_commit_txn"
    )
    assert callers == ["revoke_user_sessions", "rotate_session"], (
        "a new caller reached the unbounded post-commit borrow; give it the bounded `_execute`"
        " unless it too follows a committed write nothing retries, then update this pin"
    )


def _sqlserver_functions_referencing(attr: str) -> list[str]:
    """Every function in sqlserver.py, at any depth, that reads ``attr`` or passes it as a
    keyword. A nested function is named with its enclosing one, so a new site cannot hide."""
    import ast

    tree = ast.parse((_REPO / "messagefoundry/store/sqlserver.py").read_text(encoding="utf-8"))
    return sorted(
        {
            fn.name
            for fn in ast.walk(tree)
            if isinstance(fn, ast.AsyncFunctionDef | ast.FunctionDef)
            for node in ast.walk(fn)
            if (isinstance(node, ast.Attribute) and node.attr == attr)
            or (isinstance(node, ast.keyword) and node.arg == attr)
        }
    )


def test_sqlserver_longer_post_commit_borrow_has_exactly_its_two_writes() -> None:
    """BACKLOG #3023: the SQL Server counterpart of the Postgres pin above. The longer post-commit
    borrow is reached from ``revoke_user_sessions`` directly and from ``rotate_session`` through
    ``_write_session_txn(after_commit=True)``, the only call passing that keyword; nothing else.
    ``_borrow`` is called only by ``_acquire``, ``_acquire_after_commit`` and, for the SHORTER limit
    of the cluster coordinator's clamped statements (the lease claim since BACKLOG #1497, the
    loop's other statements and the release writes since #5064), ``_acquire_clamped``; strict mypy keeps
    ``None`` out of its ``float`` limit. A third write moved onto the longer limit would pass every offline test, so
    its callers are pinned by name."""
    assert _sqlserver_functions_referencing("_acquire_after_commit") == [
        "_write_session_txn",
        "revoke_user_sessions",
    ], (
        "a new caller reached the SQL Server longer post-commit borrow; give it `_acquire` unless"
        " it too follows a committed write nothing retries, then update this pin"
    )
    assert _sqlserver_functions_referencing("after_commit") == ["rotate_session"]
    # BACKLOG #1497 added a SHORTER borrow for the cluster lease claim, which #5064 widened to the
    # coordinator's other clamped statements; pinned the same way.
    assert _sqlserver_functions_referencing("_borrow") == [
        "_acquire",
        "_acquire_after_commit",
        "_acquire_clamped",
    ]
    # BACKLOG #5064 moved it behind _clamp_bounds, shared by the clamped read and the clamped write.
    assert _sqlserver_functions_referencing("_acquire_clamped") == ["_clamp_bounds"]
    assert _sqlserver_functions_referencing("_clamp_bounds") == ["_fetch_rows", "_write_rows"]


# --- the setting -------------------------------------------------------------


def test_store_acquire_timeout_default_matches_the_connector_tier() -> None:
    from messagefoundry.transports.database import _DEFAULT_DB_ACQUIRE_TIMEOUT

    assert StoreSettings().acquire_timeout == DEFAULT_STORE_ACQUIRE_TIMEOUT
    assert DEFAULT_STORE_ACQUIRE_TIMEOUT == _DEFAULT_DB_ACQUIRE_TIMEOUT


@pytest.mark.parametrize("bad", [0.0, -1.0, float("nan"), float("inf")])
def test_store_acquire_timeout_must_be_positive(bad: float) -> None:
    """No "0 disables" escape hatch, unlike ``command_timeout``: an unbounded pool wait is the defect
    the setting exists to remove, so it must not be configurable back. NaN passes a ``<= 0`` test
    and inf passes ``> 0``, so those two pin the finite positive form (BACKLOG #5979)."""
    with pytest.raises(ValueError, match="acquire_timeout must be > 0"):
        StoreSettings(acquire_timeout=bad)
