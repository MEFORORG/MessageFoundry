# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A per-lane claim leaves no claimed row stranded ``inflight`` when an error escapes the open
step that runs after its commit (BACKLOG #5723), and the SQLite claims keep their order, bound
their limits and stay inside SQLite's bound-variable limit (BACKLOG #5723 item 1, S05-72).

The pooled claim, ``claim_fifo_heads``, already releases every claimed row before it re-raises
such an error (BACKLOG #5735). The per-lane claims, ``claim_ready``, ``claim_next_fifo`` and
``claim_next_fifo_batch``, did not: a failed set-aside write, or an engine error in the
dead-letter path, left the whole claimed batch ``inflight`` until ``reset_stale_inflight`` at the
next start, rows already opened included. A cancellation still leaves them ``inflight``, as the
pooled claim does. SQLite runs against a real store; the server backends run offline, with their
connection stubbed, so the open step after the commit is the code under test.
"""

from __future__ import annotations

import asyncio
import contextlib
import pathlib
import sqlite3
import time
from collections.abc import Callable
from typing import Any

import pytest

from messagefoundry.store import MessageStore, OutboxItem
from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherUnavailableError,
    generate_key,
    make_cipher,
)
from messagefoundry.store.queue_tag import QueueTagError, queue_open_fault
from tests.test_claim_transient_open import (
    _CLAIMS,
    _DEST,
    Claim,
    _broken_dead_letter,
    _claim_next_fifo,
    _claim_ready,
    _OutageCipher,
    _side,
    _tamper_head,
)

_LANE = "IB_T"


async def _open(tmp_path: pathlib.Path, n: int = 3) -> tuple[MessageStore, _OutageCipher]:
    inner = make_cipher(generate_key(), write_v2=True)
    assert isinstance(inner, AesGcmCipher)
    cipher = _OutageCipher(inner)
    store = await MessageStore.open(tmp_path / "claim.db", cipher=cipher)  # type: ignore[arg-type]
    for k in range(n):
        await store.enqueue_message(channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}")])
    return store, cipher


def _rows(tmp_path: pathlib.Path) -> list[tuple[str, int]]:
    return [
        (str(s), int(a))
        for s, a in _side(
            tmp_path / "claim.db",
            "SELECT status, attempts FROM queue WHERE destination_name=? ORDER BY rowid",
            (_DEST,),
        )
    ]


def _deferred(tmp_path: pathlib.Path) -> list[bool]:
    """Per row, oldest first: whether its next attempt is in the future, not due now."""
    now = time.time()
    return [
        float(t) > now
        for (t,) in _side(
            tmp_path / "claim.db",
            "SELECT next_attempt_at FROM queue WHERE destination_name=? ORDER BY rowid",
            (_DEST,),
        )
    ]


def _start_at_two_attempts(tmp_path: pathlib.Path) -> None:
    """Rows that have been tried twice already, so an attempts undo applied twice, or not at all,
    shows (the undo floors at 0)."""
    _side(tmp_path / "claim.db", "UPDATE queue SET attempts=2")


# --- SQLite: an escaping error re-pends every claimed row ------------------------------------------


@_CLAIMS
async def test_a_failed_set_aside_write_re_pends_every_claimed_row(
    tmp_path: pathlib.Path, claim: Claim, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The first claimed row opens; the key service gives no verdict on the next, so the claim sets
    it aside, and that write fails. The claim re-raises the write's error, and every row it claimed,
    the one it already opened included, is back to ``pending`` with its attempts undone once. Only
    the row the error escaped at (with every later row, in a FIFO batch) takes the backoff."""
    store, cipher = await _open(tmp_path)
    try:
        _start_at_two_attempts(tmp_path)
        cipher.healthy_opens = 0 if claim is _claim_next_fifo else 1
        real = store.reschedule_claimed
        calls: list[int] = []

        async def fails_once(*a: Any, **kw: Any) -> None:
            calls.append(1)
            if len(calls) == 1:
                raise OSError("disk I/O error")
            await real(*a, **kw)

        monkeypatch.setattr(store, "reschedule_claimed", fails_once)
        with pytest.raises(OSError, match="disk I/O error"):
            await claim(store)
        assert _rows(tmp_path) == [("pending", 2)] * 3
        deferred = _deferred(tmp_path)
        if claim is _claim_ready:  # rows tie on due time, so which one failed is not fixed
            assert sorted(deferred) == [False, False, True]
        elif claim is _claim_next_fifo:
            assert deferred == [True, False, False]
        else:  # row one opened and is due again; row two and the row behind it are held
            assert deferred == [False, True, True]
    finally:
        await store.close()


@_CLAIMS
async def test_an_engine_error_in_the_dead_letter_path_re_pends_every_claimed_row(
    tmp_path: pathlib.Path, claim: Claim, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The head fails its tag and its dead-letter write hits an engine bug, which stays loud. No
    claimed row is left ``inflight`` behind it; the head is not due again at once."""
    store, _cipher = await _open(tmp_path)
    try:
        _start_at_two_attempts(tmp_path)
        _tamper_head(tmp_path / "claim.db")
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        with pytest.raises(TypeError):
            await claim(store)
        assert _rows(tmp_path) == [("pending", 2)] * 3
        deferred = _deferred(tmp_path)
        assert deferred[0]
        if claim is _claim_ready:  # the rows claimed with the bad head are due again at once
            assert deferred[1:] == [False, False]
    finally:
        await store.close()


async def test_an_unordered_lane_drains_the_rows_claimed_with_a_row_that_always_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row whose dead-letter path always raises must not trap the rows claimed with it: the next
    ``claim_ready`` of the same size takes and returns them."""
    store, _cipher = await _open(tmp_path)
    try:
        _tamper_head(tmp_path / "claim.db")
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        with pytest.raises(TypeError):
            await store.claim_ready(10, destination_name=_DEST)  # takes all three
        items = await store.claim_ready(10, destination_name=_DEST)
        assert sorted(i.payload for i in items) == ["B1", "B2"]
    finally:
        await store.close()


async def test_a_fifo_batch_delivers_the_rows_ahead_of_a_row_that_always_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bad row is the batch's second. The row ahead of it is due again at once and the next
    batch returns it; the bad row then holds the lane, as any set-aside head does."""
    store, _cipher = await _open(tmp_path)
    try:
        _side(
            tmp_path / "claim.db",
            "UPDATE queue SET handler_name='MOVED' WHERE rowid=(SELECT MIN(rowid)+1 FROM queue"
            " WHERE destination_name=?)",
            (_DEST,),
        )
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        with pytest.raises(TypeError):
            await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=10)
        items = await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=10)
        assert [i.payload for i in items] == ["B0"]
    finally:
        await store.close()


@_CLAIMS
async def test_a_cancelled_per_lane_claim_leaves_its_rows_inflight(
    tmp_path: pathlib.Path, claim: Claim, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancellation is a teardown, which leaves the claimed rows ``inflight`` for
    ``reset_stale_inflight`` with the claim's attempts in place, as the pooled claim does; only an
    ``Exception`` releases them."""
    store, cipher = await _open(tmp_path)
    try:
        cipher.healthy_opens = 0

        async def cancelled(*_a: Any, **_kw: Any) -> None:
            raise asyncio.CancelledError

        monkeypatch.setattr(store, "_dead_letter_unopenable", cancelled)
        with pytest.raises(asyncio.CancelledError):
            await claim(store)
        claimed = 1 if claim is _claim_next_fifo else 3
        assert _rows(tmp_path) == [("inflight", 1)] * claimed + [("pending", 0)] * (3 - claimed)
    finally:
        await store.close()


# --- SQLite: order, limits and the bound-variable limit (S05-72) -----------------------------------


async def test_claim_ready_returns_rows_in_due_order(tmp_path: pathlib.Path) -> None:
    """``claim_ready`` picks the rows due first, and returns them in that order rather than in
    whatever order the re-read of the claimed ids yields."""
    store, _cipher = await _open(tmp_path, 0)
    try:
        await store.enqueue_message(
            channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}") for k in range(8)]
        )
        # The later the row was enqueued, the sooner it falls due; all are due now.
        _side(tmp_path / "claim.db", "UPDATE queue SET next_attempt_at=1000.0-rowid")
        items = await store.claim_ready(10, destination_name=_DEST)
        assert [i.payload for i in items] == [f"B{k}" for k in reversed(range(8))]
    finally:
        await store.close()


async def test_a_negative_limit_claims_nothing_and_is_refused(tmp_path: pathlib.Path) -> None:
    """SQLite reads a negative ``LIMIT`` as no limit, so a negative claim limit would claim every
    due row of the stage. The claims refuse it, as Postgres refuses a negative ``LIMIT``, and leave
    every row as it was."""
    store, _cipher = await _open(tmp_path)
    try:
        with pytest.raises(ValueError, match="limit"):
            await store.claim_ready(-1)
        with pytest.raises(ValueError, match="limit"):
            await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=-1)
        assert _rows(tmp_path) == [("pending", 0)] * 3
    finally:
        await store.close()


async def test_the_pooled_claim_refuses_a_lane_limit_below_one(tmp_path: pathlib.Path) -> None:
    """The check is an explicit refusal, not an ``assert`` that ``python -O`` strips."""
    store, _cipher = await _open(tmp_path)
    try:
        for bad in (0, -1):
            with pytest.raises(ValueError, match="per_lane_limit"):
                await store.claim_fifo_heads("ingress", [_LANE], per_lane_limit=bad)
    finally:
        await store.close()


_FEW_VARIABLES = 600  # below the claimed-row count, above the claim's own id chunk


async def _limit_variables(store: MessageStore) -> None:
    """Lower the connection's bound-variable limit, as an older SQLite build (999 before 3.32)
    sets it, so a claim of more rows than the limit is reached with a few hundred rows."""
    db: Any = store._db
    await db._execute(db._conn.setlimit, sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, _FEW_VARIABLES)


@pytest.mark.parametrize("batch", [False, True], ids=["claim_ready", "claim_next_fifo_batch"])
async def test_a_claim_larger_than_the_variable_limit_still_claims(
    tmp_path: pathlib.Path, batch: bool
) -> None:
    store, _cipher = await _open(tmp_path, 0)
    try:
        n = _FEW_VARIABLES + 100
        await store.enqueue_message(
            channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}") for k in range(n)]
        )
        await _limit_variables(store)
        if batch:
            items = await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=n + 10)
            assert [i.payload for i in items] == [f"B{k}" for k in range(n)]  # lane order kept
        else:
            items = await store.claim_ready(n + 10, destination_name=_DEST)
            assert sorted(i.payload for i in items) == sorted(f"B{k}" for k in range(n))
        assert _rows(tmp_path) == [("inflight", 1)] * n
    finally:
        await store.close()


async def test_a_pooled_claim_larger_than_the_variable_limit_still_claims(
    tmp_path: pathlib.Path,
) -> None:
    store, _cipher = await _open(tmp_path, 0)
    try:
        n = _FEW_VARIABLES + 100
        for t in range(n):
            await store.enqueue_ingress(channel_id=_LANE, raw=f"MSH|{t}", now=100.0 + t)
        await _limit_variables(store)
        heads = await store.claim_fifo_heads("ingress", [_LANE], per_lane_limit=n + 10)
        assert [i.payload for i in heads.by_lane[_LANE]] == [f"MSH|{t}" for t in range(n)]
    finally:
        await store.close()


# --- the server backends, offline --------------------------------------------------------------------


def _server_row(k: int, *, payload: bool) -> dict[str, Any]:
    row: dict[str, Any] = {
        "id": f"row-{k}",
        "message_id": f"m{k}",
        "channel_id": _LANE,
        "destination_name": None,
        "handler_name": None,
        "attempts": 1,
        "stage": "ingress",
        "created_at": 1.0,
        "seq": k,
    }
    if payload:
        row["payload"] = "sealed"
    return row


class _PgConn:
    """A Postgres connection that returns the claimed rows the test scripts."""

    def __init__(self, rows: list[dict[str, Any]]) -> None:
        self.rows = rows

    def transaction(self, **_kw: Any) -> contextlib.nullcontext[None]:
        return contextlib.nullcontext()

    async def execute(self, *_a: Any) -> str:
        return "UPDATE 0"

    async def fetch(self, *_a: Any) -> list[dict[str, Any]]:
        return list(self.rows)

    async def fetchrow(self, *_a: Any) -> dict[str, Any] | None:
        return self.rows[0] if self.rows else None

    async def fetchval(self, *_a: Any) -> None:
        return None


class _MsCursor:
    """A SQL Server cursor that answers each statement with the next scripted result set."""

    def __init__(self, script: list[list[dict[str, Any]]]) -> None:
        self.script = script  # shared with the store, so _prepare can reshape it
        self.description: list[tuple[str]] | None = None
        self._rows: list[tuple[Any, ...]] = []

    async def execute(self, *_a: Any) -> None:
        rows = self.script.pop(0)
        cols = list(rows[0]) if rows else []
        self.description = [(c,) for c in cols]
        self._rows = [tuple(r[c] for c in cols) for r in rows]

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None


class _MsConn:
    async def rollback(self) -> None:
        return None


def _server_store(backend: str, released: list[tuple[str, str]]) -> Any:
    """A server store with no pool, whose claim statements return three claimed ingress rows and
    whose ``release_claimed`` records the ids it is handed."""
    rows = [_server_row(k, payload=backend == "sqlserver") for k in range(1, 4)]
    store: Any = None
    if backend == "postgres":
        from messagefoundry.store.postgres import PostgresStore  # noqa: PLC0415

        store = PostgresStore.__new__(PostgresStore)
        store._settings = type("S", (), {"lease_ttl_seconds": 30.0})()
        store._owner = "node"
        conn = _PgConn(rows)
        store._timed_acquire = lambda: contextlib.nullcontext(conn)

        async def fetchall(*_a: Any) -> list[dict[str, Any]]:
            return list(rows)

        store._fetchall = fetchall
    else:
        from messagefoundry.store.sqlserver import SqlServerStore  # noqa: PLC0415

        store = SqlServerStore.__new__(SqlServerStore)
        # One statement by default; _prepare puts claim_next_fifo_batch's lock SELECT first.
        script = [rows]
        cur = _MsCursor(script)
        store._script = script
        store._acquire = lambda: contextlib.nullcontext(_MsConn())
        store._cursor = lambda _conn: contextlib.nullcontext(cur)

        async def commit(_conn: Any) -> None:
            return None

        store._commit = commit
    store._rows = rows  # the list the scripted statements return, for _prepare to trim
    store._leader_epoch = None
    store._lease_key = None
    store._cipher = make_cipher(generate_key(), write_v2=True)

    # Recorded, never asserted here: release_unreturned swallows an error its write raises.
    async def release_claimed(ids: Any, now: float | None = None) -> None:
        released.extend(("now", i) for i in ids)

    async def reschedule_claimed(
        ids: Any, next_attempt_at: float, now: float | None = None
    ) -> None:
        when = "later" if next_attempt_at > time.time() else "past"
        released.extend((when, i) for i in ids)

    store.release_claimed = release_claimed
    store.reschedule_claimed = reschedule_claimed
    return store


async def _server_claim(which: str, store: Any) -> Any:
    if which == "claim_ready":
        return await store.claim_ready(10, stage="ingress", channel_id=_LANE)
    if which == "claim_next_fifo":
        return await store.claim_next_fifo(_LANE, stage="ingress")
    return await store.claim_next_fifo_batch(_LANE, stage="ingress", limit=10)


def _open_attr(backend: str) -> str:
    """The method each server backend opens a claimed row with."""
    return "_outbox_item" if backend == "postgres" else "_open_claimed"


def _opener(backend: str, *, refuse: Callable[[str], bool]) -> Callable[..., Any]:
    """An opener for ``backend`` that refuses, for its own content, each row ``refuse`` names."""

    def opened(r: Any, *_a: Any) -> Any:
        if refuse(r["id"]):
            raise QueueTagError("t")
        return "body" if backend == "sqlserver" else OutboxItem.from_row(r, "body")

    return opened


_SERVER = pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
_SERVER_CLAIMS = pytest.mark.parametrize(
    "which", ["claim_ready", "claim_next_fifo", "claim_next_fifo_batch"]
)


def _prepare(backend: str, which: str, store: Any) -> list[str]:
    """Shape the scripted result sets for ``which`` and return the ids it claims."""
    n = 1 if which == "claim_next_fifo" else 3
    del store._rows[n:]
    if backend == "sqlserver" and which == "claim_next_fifo_batch":
        lock = [{"id": r["id"], "next_attempt_at": 0.0, "seq": r["seq"]} for r in store._rows]
        store._script[:] = [lock, store._rows]
    return [f"row-{k}" for k in range(1, n + 1)]


@_SERVER
@_SERVER_CLAIMS
@pytest.mark.parametrize("fault", ["escaping", "set-aside-fails"])
async def test_a_server_per_lane_claim_releases_every_row_on_an_escaping_error(
    backend: str, which: str, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The error escapes at row two (at row one, for the single FIFO claim). That row, and in a
    FIFO batch the row behind it, is re-pended with the backoff; every other claimed row is
    released due at once, the opened row one included."""
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    _prepare(backend, which, store)
    # Row one opens and row two is refused; the single FIFO claim takes only row one, refused.
    first = "row-0" if which == "claim_next_fifo" else "row-1"
    monkeypatch.setattr(store, _open_attr(backend), _opener(backend, refuse=lambda i: i != first))
    error: Exception
    if fault == "escaping":
        error = ValueError("not a bug")

        async def escaping(*_a: Any, **_kw: Any) -> None:
            raise error

        monkeypatch.setattr(store, "_dead_letter_unopenable", escaping)
    else:
        error = OSError("disk I/O error")

        async def no_verdict(*_a: Any, **_kw: Any) -> Any:
            return queue_open_fault(CipherUnavailableError("down"))

        record = store.reschedule_claimed
        calls: list[int] = []

        async def fails_once(*a: Any, **kw: Any) -> None:
            calls.append(1)
            if len(calls) == 1:
                raise error  # the set-aside write; the re-pend after it lands
            await record(*a, **kw)

        monkeypatch.setattr(store, "_dead_letter_unopenable", no_verdict)
        monkeypatch.setattr(store, "reschedule_claimed", fails_once)
    with pytest.raises(type(error)) as raised:
        await _server_claim(which, store)
    assert raised.value is error
    expected = {
        "claim_ready": [("later", "row-2"), ("now", "row-1"), ("now", "row-3")],
        "claim_next_fifo": [("later", "row-1")],
        "claim_next_fifo_batch": [("later", "row-2"), ("later", "row-3"), ("now", "row-1")],
    }[which]
    assert released == expected


@_SERVER
@_SERVER_CLAIMS
async def test_a_cancelled_server_per_lane_claim_releases_nothing(
    backend: str, which: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    _prepare(backend, which, store)
    monkeypatch.setattr(store, _open_attr(backend), _opener(backend, refuse=lambda _i: True))

    async def cancelled(*_a: Any, **_kw: Any) -> None:
        raise asyncio.CancelledError

    monkeypatch.setattr(store, "_dead_letter_unopenable", cancelled)
    with pytest.raises(asyncio.CancelledError):
        await _server_claim(which, store)
    assert released == []


@_SERVER
@_SERVER_CLAIMS
async def test_a_server_claim_that_opens_every_row_releases_nothing(
    backend: str, which: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: with no error, nothing is released and every claimed row is returned."""
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    claimed = _prepare(backend, which, store)
    monkeypatch.setattr(store, _open_attr(backend), _opener(backend, refuse=lambda _i: False))
    got = await _server_claim(which, store)
    items = [got] if which == "claim_next_fifo" else got
    assert [i.id for i in items] == claimed
    assert released == []


@_SERVER
async def test_a_server_claim_refuses_a_negative_limit(backend: str) -> None:
    """The server claims refuse a negative limit before any statement runs, as SQLite does."""
    store = _server_store(backend, [])
    with pytest.raises(ValueError, match="limit"):
        await store.claim_ready(-1, stage="ingress", channel_id=_LANE)
    with pytest.raises(ValueError, match="limit"):
        await store.claim_next_fifo_batch(_LANE, stage="ingress", limit=-1)
