# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""How a per-lane claim settles an open failure, and what it leaves for a holder when an error
escapes the open step that runs after its commit (BACKLOG #5723); and the SQLite claims keep their
order, bound their limits and stay inside SQLite's bound-variable limit (BACKLOG #5723 item 1,
S05-72).

An engine error in the open step is set aside and logged, never raised (decision C1). The one
error a per-lane claim, ``claim_ready``, ``claim_next_fifo`` or ``claim_next_fifo_batch``, still
raises is a set-aside write that failed or that a fenced row refused; a row the write finds in
flight under another claim's stamp is left to that claim, logged, and the claim returns. On the
raise it writes nothing more and hands every claimed ref to
``held_out``, for a holder's ``repend_held`` (design M2, M3). No engine call site passes
``held_out`` yet (the runner holder, design M4, is not built), so until it is those rows stay
``inflight`` until ``reset_stale_inflight``. A cancellation leaves them ``inflight`` as well.
SQLite runs against a real store; the server backends run offline, with their connection stubbed,
so the open step after the commit is the code under test.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import pathlib
import sqlite3
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

import pytest

from messagefoundry.store import MessageStore, OutboxItem
from messagefoundry.store.crypto import (
    AesGcmCipher,
    CipherUnavailableError,
    generate_key,
    make_cipher,
)
from messagefoundry.store.queue_tag import (
    TRANSIENT_OPEN_BACKOFF_SECONDS,
    QueueOpenFault,
    QueueTagError,
    RependReport,
    queue_open_fault,
)
from tests.test_claim_fifo_heads import (
    _BACKEND_MODULE,
    _POSTGRES_ON,
    _SQLSERVER_ON,
    _exec,
    _open_postgres,
    _open_sqlserver,
    _query,
    _seed_ingress,
)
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


async def test_an_unordered_lane_drains_the_rows_claimed_with_a_row_that_always_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row whose dead-letter path always hits an engine bug must not trap the rows claimed with
    it: the same claim sets that row aside and returns the others (#5723 decision C1)."""
    store, _cipher = await _open(tmp_path)
    try:
        _tamper_head(tmp_path / "claim.db")
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        items = await store.claim_ready(10, destination_name=_DEST)  # takes all three
        assert sorted(i.payload for i in items) == ["B1", "B2"]
        assert _rows(tmp_path)[0] == ("pending", 0) and _deferred(tmp_path)[0]
    finally:
        await store.close()


async def test_a_fifo_batch_delivers_the_rows_ahead_of_a_row_that_always_raises(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bad row is the batch's second. The same claim returns the row ahead of it, and sets the
    bad row aside with the row behind it, so it then holds the lane as any set-aside head does."""
    store, _cipher = await _open(tmp_path)
    try:
        _side(
            tmp_path / "claim.db",
            "UPDATE queue SET handler_name='MOVED' WHERE rowid=(SELECT MIN(rowid)+1 FROM queue"
            " WHERE destination_name=?)",
            (_DEST,),
        )
        monkeypatch.setattr(store, "dead_letter_now", _broken_dead_letter)
        items = await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=10)
        assert [i.payload for i in items] == ["B0"]
        assert _deferred(tmp_path)[1:] == [True, True]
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

    async def repend_held(refs: Any, *, until: float, now: float | None = None) -> Any:
        from messagefoundry.store.queue_tag import RependReport  # noqa: PLC0415 -- new name

        when = "later" if until > time.time() else "past"
        released.extend((when, i) for i, _stamp in refs)
        return RependReport(matched=frozenset(i for i, _stamp in refs))

    store.release_claimed = release_claimed
    store.reschedule_claimed = reschedule_claimed
    store.repend_held = repend_held
    return store


async def _server_claim(which: str, store: Any, held: list[Any] | None = None) -> Any:
    if which == "claim_ready":
        return await store.claim_ready(10, stage="ingress", channel_id=_LANE, held_out=held)
    if which == "claim_next_fifo":
        return await store.claim_next_fifo(_LANE, stage="ingress", held_out=held)
    return await store.claim_next_fifo_batch(_LANE, stage="ingress", limit=10, held_out=held)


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
async def test_a_server_per_lane_claim_holds_every_row_for_the_holder_on_an_escaping_error(
    backend: str, which: str, fault: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The error escapes at row two (at row one, for the single FIFO claim). The claim writes
    nothing more: it raises the error bare, releases no row, and has already handed every claimed
    ref to ``held_out``, so the holder's ``repend_held`` puts them back (#5723 design M3)."""
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    ids = _prepare(backend, which, store)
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

        async def failing_set_aside(*_a: Any, **_kw: Any) -> Any:
            raise error

        monkeypatch.setattr(store, "_dead_letter_unopenable", no_verdict)
        monkeypatch.setattr(store, "repend_held", failing_set_aside)
    held: list[tuple[str, float]] = []
    with pytest.raises(type(error)) as raised:
        await _server_claim(which, store, held)
    assert raised.value is error
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert released == []
    assert [i for i, _stamp in held] == ids
    assert len({stamp for _i, stamp in held}) == 1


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


def _bare_server_store(backend: str) -> Any:
    """A server store built with no pool, settings or cipher: any statement the claim tried to run
    would fail on a missing attribute, so only a refusal made first raises ``ValueError``."""
    if backend == "postgres":
        from messagefoundry.store.postgres import PostgresStore  # noqa: PLC0415

        return PostgresStore.__new__(PostgresStore)
    from messagefoundry.store.sqlserver import SqlServerStore  # noqa: PLC0415

    return SqlServerStore.__new__(SqlServerStore)


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_a_server_claim_refuses_a_negative_limit(backend: str) -> None:
    """The server claims refuse a negative limit before any statement runs, as SQLite does."""
    store = _bare_server_store(backend)
    with pytest.raises(ValueError, match="limit"):
        await store.claim_ready(-1, stage="ingress", channel_id=_LANE)
    with pytest.raises(ValueError, match="limit"):
        await store.claim_next_fifo_batch(_LANE, stage="ingress", limit=-1)


# --- one rule for the open step, on every backend (#5723 design items 3 and 5) ----------------------

#: The text an engine error carries in these tests. It must never reach a log record: a traceback
#: prints the raising line's source, so each raise names this constant rather than spelling it.
_SECRET = "words the error carries"


def _open_failures() -> list[tuple[str, Callable[[], Exception], str]]:
    """Each kind of error an opener can raise, and the route every backend must take for it."""
    from messagefoundry.store.crypto import AADComponentError, CipherError  # noqa: PLC0415

    return [
        ("tag", lambda: QueueTagError("t"), "dead"),
        ("cipher-verdict", lambda: CipherError("bad cell"), "dead"),
        # Both a CipherError and a TypeError: a corrupt row, so the verdict wins (approval change 1).
        ("aad-component", lambda: AADComponentError("bad aad"), "dead"),
        ("no-verdict", lambda: CipherUnavailableError("down"), "set-aside"),
        ("store-read", lambda: OSError("disk I/O error"), "set-aside"),
        ("programming", lambda: TypeError(_SECRET), "engine"),
        ("unclassified", lambda: ValueError(_SECRET), "engine"),
    ]


class _Writes:
    """Records the dead-letter and audit writes a classifier makes, for any backend."""

    def __init__(self) -> None:
        self.dead: list[str] = []
        self.audited: list[str] = []

    async def dead_letter_now(self, outbox_id: str, *_a: Any, **_kw: Any) -> bool:
        self.dead.append(outbox_id)
        return True

    async def record_audit(self, action: str, **_kw: Any) -> None:
        self.audited.append(action)


async def _settle(backend: str, tmp_path: pathlib.Path, exc: Exception) -> tuple[Any, _Writes]:
    """Hand ``exc`` to ``backend``'s open-step classifier for one claimed row; return its result."""
    writes = _Writes()
    row = {"id": "row-1", "message_id": "m", "stage": "outbound", "channel_id": "IB"}
    if backend == "sqlite":
        store, _cipher = await _open(tmp_path, 0)
        try:
            store.dead_letter_now = writes.dead_letter_now  # type: ignore[method-assign]
            store.record_audit = writes.record_audit  # type: ignore[method-assign]
            return await store._dead_letter_unopenable(row, exc), writes  # type: ignore[arg-type]
        finally:
            await store.close()
    store = _server_store(backend, [])
    store.dead_letter_now = writes.dead_letter_now
    store.record_audit = writes.record_audit
    if backend == "sqlserver":
        return await store._dead_letter_unopenable(row, "outbound", exc), writes
    return await store._dead_letter_unopenable(row, exc), writes


_EVERY_BACKEND = pytest.mark.parametrize("backend", ["sqlite", "postgres", "sqlserver"])


@_EVERY_BACKEND
@pytest.mark.parametrize("kind", [k for k, _e, _r in _open_failures()])
async def test_every_backend_settles_an_open_failure_the_same_way(
    backend: str, kind: str, tmp_path: pathlib.Path
) -> None:
    """A verdict on the row dead-letters it; a key service's silence or a failed store read sets it
    aside; any other error is the engine's, and sets it aside as an engine fault. Never raised."""
    make, route = next((e, r) for k, e, r in _open_failures() if k == kind)
    fault, writes = await _settle(backend, tmp_path, make())
    if route == "dead":
        assert fault is None
        assert writes.dead == ["row-1"]
    else:
        assert writes.dead == []
        assert isinstance(fault, QueueOpenFault)
        # Imported after the behaviour is asserted, so a head without the name fails on behaviour.
        from messagefoundry.store.queue_tag import ClaimEngineFault  # noqa: PLC0415

        assert isinstance(fault, ClaimEngineFault) is (route == "engine")
        assert _SECRET not in str(fault)
        assert fault.__cause__ is None and fault.__context__ is None


def _engine_records(caplog: pytest.LogCaptureFixture) -> list[Any]:
    return [r for r in caplog.records if r.levelno >= 40 and "Traceback" in r.getMessage()]


def _assert_one_loud_record(caplog: pytest.LogCaptureFixture, raiser: str) -> None:
    """One ERROR record with a traceback through ``raiser``, naming the error's type and never
    its text. The record holds the formatted text only, never the error or its frames, so a
    handler that keeps records keeps no claim frame alive."""
    import logging  # noqa: PLC0415

    records = _engine_records(caplog)
    assert len(records) == 1, [r.getMessage() for r in caplog.records]
    text = logging.Formatter().format(records[0])
    assert "TypeError" in text
    assert _SECRET not in text
    assert f"in {raiser}" in text  # the frame that raised, with its source line
    assert records[0].exc_info is None


@_CLAIMS
async def test_a_programming_error_opening_a_row_is_logged_and_never_dead_lettered(
    tmp_path: pathlib.Path,
    claim: Claim,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """SQLite, each per-lane claim: the opener raises an engine bug on the lane's head. The row is
    set aside with the backoff, never dead-lettered, and the claim does not raise."""
    store, _cipher = await _open(tmp_path)
    try:
        real = store._outbox_item_from_row
        first = True

        async def raising_opener(row: Any) -> Any:
            nonlocal first
            if first:
                first = False
                raise TypeError(_SECRET)
            return await real(row)

        monkeypatch.setattr(store, "_outbox_item_from_row", raising_opener)
        caplog.set_level(30)
        got = await claim(store)
        statuses = [s for s, _a in _rows(tmp_path)]
        assert "dead" not in statuses
        assert _deferred(tmp_path)[0]  # the head is set aside with the backoff
        if claim is _claim_ready:
            assert len(got) == 2  # the unordered lane's other rows still deliver
        else:
            assert got == []  # a FIFO lane holds behind its set-aside head
        _assert_one_loud_record(caplog, "raising_opener")
    finally:
        await store.close()


async def test_a_programming_error_opening_a_pooled_row_is_that_lanes_engine_fault(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """SQLite ``claim_fifo_heads``: lane B's head raises an engine bug on open. Lane A is returned
    opened; lane B's rows come back as engine-fault items for T17, and nothing is dead-lettered."""
    store, _cipher = await _open(tmp_path, 0)
    try:
        for t, lane in enumerate(["IB_A", "IB_B"]):
            for k in range(2):
                await store.enqueue_ingress(channel_id=lane, raw=f"MSH|{lane}{k}", now=100.0 + t)
        real = store._outbox_item_from_row

        async def raising_opener(row: Any) -> Any:
            if row["channel_id"] == "IB_B":
                raise TypeError(_SECRET)
            return await real(row)

        monkeypatch.setattr(store, "_outbox_item_from_row", raising_opener)
        caplog.set_level(30)
        heads = await store.claim_fifo_heads("ingress", ["IB_A", "IB_B"], per_lane_limit=10)
        assert [i.payload for i in heads.by_lane["IB_A"]] == ["MSH|IB_A0", "MSH|IB_A1"]
        dead = _side(tmp_path / "claim.db", "SELECT COUNT(*) FROM queue WHERE status='dead'")
        assert dead == [(0,)]
        lane_b = heads.by_lane["IB_B"]
        assert len(lane_b) == 2
        from messagefoundry.store.queue_tag import ClaimEngineFault  # noqa: PLC0415 -- new name

        assert all(isinstance(i.open_fault, ClaimEngineFault) for i in lane_b)
        _assert_one_loud_record(caplog, "raising_opener")
    finally:
        await store.close()


@_SERVER
@_SERVER_CLAIMS
async def test_a_server_per_lane_claim_sets_an_engine_error_aside(
    backend: str, which: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The server twins, offline: the opener raises an engine bug at the first claimed row. The
    claim does not raise; that row (and in a FIFO claim every later row) is set aside with the
    backoff, nothing is dead-lettered, and an unordered claim returns its other rows."""
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    claimed = _prepare(backend, which, store)
    writes = _Writes()
    store.dead_letter_now = writes.dead_letter_now
    store.record_audit = writes.record_audit

    def raising_opener(r: Any, *_a: Any) -> Any:
        if r["id"] == claimed[0]:
            raise TypeError(_SECRET)
        return "body" if backend == "sqlserver" else OutboxItem.from_row(r, "body")

    monkeypatch.setattr(store, _open_attr(backend), raising_opener)
    caplog.set_level(30)
    got = await _server_claim(which, store)
    items = [] if got is None else ([got] if which == "claim_next_fifo" else got)
    assert writes.dead == []
    if which == "claim_ready":
        assert [i.id for i in items] == claimed[1:]
        assert released == [("later", claimed[0])]
    else:
        assert items == []
        assert released == [("later", i) for i in claimed]
    _assert_one_loud_record(caplog, "raising_opener")


@_SERVER
async def test_a_server_pooled_claim_makes_an_engine_error_that_lanes_t17_fault(
    backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Offline: lane B's opener raises an engine bug. Lane A is returned; lane B's rows carry
    ``ClaimEngineFault``; nothing is released or dead-lettered."""
    released: list[tuple[str, str]] = []
    store = _server_store(backend, released)
    writes = _Writes()
    store.dead_letter_now = writes.dead_letter_now
    store.record_audit = writes.record_audit
    by_lane_rows = {
        "A": [_server_row(1, payload=True), _server_row(2, payload=True)],
        "B": [_server_row(3, payload=True), _server_row(4, payload=True)],
    }
    for r in by_lane_rows["B"]:
        r["channel_id"] = "B"

    def raising_opener(r: Any, *_a: Any) -> Any:
        if r["channel_id"] == "B":
            raise TypeError(_SECRET)
        return "body" if backend == "sqlserver" else OutboxItem.from_row(r, "body")

    monkeypatch.setattr(store, _open_attr(backend), raising_opener)
    if backend == "sqlserver":
        by_lane = await store._open_claimed_heads(by_lane_rows, "ingress", set())
    else:
        by_lane = await store._open_claimed_heads(by_lane_rows, set())
    assert [i.id for i in by_lane["A"]] == ["row-1", "row-2"]
    assert [i.id for i in by_lane["B"]] == ["row-3", "row-4"]
    assert released == [] and writes.dead == []
    from messagefoundry.store.queue_tag import ClaimEngineFault  # noqa: PLC0415 -- new name

    assert all(isinstance(i.open_fault, ClaimEngineFault) for i in by_lane["B"])


# --- the claim stamp, the held refs and the put-back write (#5723 design M1 to M3) -----------------


async def test_two_claims_of_one_row_in_one_store_never_share_a_stamp(
    tmp_path: pathlib.Path,
) -> None:
    """A claim stamps ``updated_at`` with a value unique within the store instance, even when the
    caller passes the same ``now`` twice (approval change 4)."""
    store, _cipher = await _open(tmp_path, 1)
    try:
        at = time.time() + 10.0  # due, and the same value for both claims
        first = await store.claim_next_fifo(_DEST, now=at)
        assert first is not None
        await store.release_claimed([first.id])
        second = await store.claim_next_fifo(_DEST, now=at)
        assert second is not None and second.id == first.id
        assert first.claim_stamp is not None and second.claim_stamp is not None
        assert second.claim_stamp > first.claim_stamp >= at
        stored = _side(
            tmp_path / "claim.db", "SELECT updated_at FROM queue WHERE id=?", (first.id,)
        )
        assert stored == [(second.claim_stamp,)]
    finally:
        await store.close()


@_CLAIMS
async def test_a_failed_set_aside_write_leaves_every_claimed_row_held_for_the_holder(
    tmp_path: pathlib.Path, claim: Claim, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The claim writes its refs to ``held_out`` right after its commit. When its set-aside write
    fails, the claim writes nothing more: every claimed row stays ``inflight``, and the holder's
    ``repend_held`` of those refs puts each back with its attempts undone once."""
    store, cipher = await _open(tmp_path)
    try:
        _start_at_two_attempts(tmp_path)
        cipher.healthy_opens = 0 if claim is _claim_next_fifo else 1

        async def failing(*_a: Any, **_kw: Any) -> Any:
            raise OSError("disk I/O error")

        monkeypatch.setattr(store, "repend_held", failing)
        held: list[tuple[str, float]] = []
        with pytest.raises(OSError):
            await _claim_holding(store, claim, held)
        claimed = 1 if claim is _claim_next_fifo else 3
        assert len(held) == claimed
        assert _rows(tmp_path) == [("inflight", 3)] * claimed + [("pending", 2)] * (3 - claimed)
        monkeypatch.undo()
        report = await store.repend_held(held, until=time.time() + 60.0)
        assert report.matched == frozenset(i for i, _s in held)
        assert report.unaccounted == report.fenced == frozenset()
        assert _rows(tmp_path) == [("pending", 2)] * 3
    finally:
        await store.close()


async def _claim_holding(store: MessageStore, claim: Claim, held: list[Any]) -> list[Any]:
    if claim is _claim_ready:
        return await store.claim_ready(10, destination_name=_DEST, held_out=held)
    if claim is _claim_next_fifo:
        one = await store.claim_next_fifo(_DEST, held_out=held)
        return [] if one is None else [one]
    return await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=10, held_out=held)


@_CLAIMS
async def test_an_escaping_claim_error_carries_no_cause_or_context(
    tmp_path: pathlib.Path, claim: Claim, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed set-aside write is an error a per-lane claim raises. It leaves with no cause
    and no context, so the key service's error it was raised under (BACKLOG #2318) never travels
    with it, and it keeps its own traceback."""
    store, cipher = await _open(tmp_path)
    try:
        cipher.healthy_opens = 0

        async def failing(*_a: Any, **_kw: Any) -> Any:
            raise OSError("disk I/O error")

        monkeypatch.setattr(store, "reschedule_claimed", failing)
        monkeypatch.setattr(store, "repend_held", failing, raising=False)
        with pytest.raises(OSError) as raised:
            await claim(store)
        assert raised.value.__cause__ is None
        assert raised.value.__context__ is None
        assert raised.value.__traceback__ is not None
    finally:
        await store.close()


def _reachable_locals(exc: BaseException) -> list[Any]:
    """Every local of every frame ``exc``'s traceback passes through, containers flattened once."""
    import traceback  # noqa: PLC0415

    seen: list[Any] = []
    for frame, _line in traceback.walk_tb(exc.__traceback__):
        for value in frame.f_locals.values():
            seen.append(value)
            if isinstance(value, dict):
                seen.extend(value.values())
            elif isinstance(value, (list, tuple, set)):
                seen.extend(value)
    flat: list[Any] = []
    for value in seen:
        flat.append(value)
        if isinstance(value, (list, tuple)):
            flat.extend(value)
    return flat


def _holds_plaintext(values: list[Any], text: str) -> bool:
    for value in values:
        if isinstance(value, str) and text in value:
            return True
        if isinstance(value, OutboxItem) and text in value.payload:
            return True
    return False


async def test_no_opened_body_is_reachable_from_a_pooled_claim_error(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lane A's rows open; an error then escapes lane B's handling. No frame the error passes
    through still holds lane A's opened bodies (BACKLOG #6706)."""
    store, cipher = await _open(tmp_path, 0)
    try:
        for t, lane in enumerate(["IB_A", "IB_B"]):
            await store.enqueue_ingress(channel_id=lane, raw=f"MSH|SENTINEL-{lane}", now=100.0 + t)
        real = store._outbox_item_from_row

        async def raising_opener(row: Any) -> Any:
            if row["channel_id"] == "IB_B":
                raise CipherUnavailableError("down")
            return await real(row)

        async def escaping(*_a: Any, **_kw: Any) -> Any:
            raise ValueError("escapes")

        monkeypatch.setattr(store, "_outbox_item_from_row", raising_opener)
        monkeypatch.setattr(store, "_dead_letter_unopenable", escaping)
        with pytest.raises(ValueError) as raised:
            await store.claim_fifo_heads("ingress", ["IB_A", "IB_B"], per_lane_limit=10)
        assert not _holds_plaintext(_reachable_locals(raised.value), "SENTINEL-IB_A")
        assert raised.value.__context__ is None
    finally:
        await store.close()


# --- repend_held on every backend: live arms run under MEFOR_TEST_POSTGRES / MEFOR_TEST_SQLSERVER --


@pytest.fixture(params=["sqlite", "sqlserver", "postgres"])
async def any_store(request: pytest.FixtureRequest, tmp_path: pathlib.Path) -> AsyncIterator[Any]:
    """A store on each backend; the server arms run only where CI's live legs set their env."""
    backend = request.param
    if backend == "sqlserver" and not _SQLSERVER_ON:
        pytest.skip("set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* env) to run the SQL Server case")
    if backend == "postgres" and not _POSTGRES_ON:
        pytest.skip("set MEFOR_TEST_POSTGRES=1 (+ MEFOR_STORE_* env) to run the Postgres case")
    opened: Any
    if backend == "sqlite":
        opened = await MessageStore.open(tmp_path / "heads.db")
    else:
        opened = await (_open_sqlserver if backend == "sqlserver" else _open_postgres)(tmp_path)
    opened._test_backend = backend
    try:
        yield opened
    finally:
        await opened.close()


async def test_repend_held_reports_each_id(any_store: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """One ref per state: put back by this write (``matched``), already settled or gone
    (``settled``), and in flight under a stamp this holder did not write (``unaccounted``, or on
    Postgres ``other_node`` when the row's ``owner`` names another node). Chunked one ref per
    statement, so the write spans several chunks. A retry after the write landed reads the rows it
    put back as ``settled``, which is how an unknown commit resolves."""
    import importlib  # noqa: PLC0415

    store = any_store
    backend = store._test_backend
    monkeypatch.setattr(
        importlib.import_module(_BACKEND_MODULE[backend]), "_REPEND_REFS_PER_CHUNK", 1
    )
    await _seed_ingress(store, "IB_R", [100.0, 101.0, 102.0, 103.0])
    held: list[tuple[str, float]] = []
    items = await store.claim_next_fifo_batch("IB_R", stage="ingress", limit=10, held_out=held)
    assert [i.id for i in items] == [i for i, _s in held]
    assert [i.claim_stamp for i in items] == [s for _i, s in held]
    a, b, c, d = held
    await _exec(store, "UPDATE queue SET status=? WHERE id=?", ("done", b[0]))
    await _exec(store, "UPDATE queue SET updated_at=? WHERE id=?", (c[1] + 1.0, c[0]))
    if backend == "postgres":
        await _exec(store, "UPDATE queue SET owner=? WHERE id=?", ("another-node", c[0]))
    until = time.time() + 300.0
    report = await store.repend_held([a, b, c, d, ("no-such-row", 1.0)], until=until)
    assert report.matched == {a[0], d[0]}
    assert report.settled == {b[0], "no-such-row"}
    assert report.fenced == frozenset()
    if backend == "postgres":
        assert report.other_node == {c[0]} and report.unaccounted == frozenset()
    else:
        assert report.unaccounted == {c[0]} and report.other_node == frozenset()
    rows = {
        r["id"]: r
        for r in await _query(
            store,
            "SELECT id, status, attempts, next_attempt_at FROM queue WHERE channel_id=?",
            ("IB_R",),
        )
    }
    for put_back in (a[0], d[0]):
        assert rows[put_back]["status"] == "pending"
        assert rows[put_back]["attempts"] == 0
        assert float(rows[put_back]["next_attempt_at"]) == until
    assert rows[c[0]]["status"] == "inflight" and rows[c[0]]["attempts"] == 1
    again = await store.repend_held([a, d], until=until)
    assert again.settled == {a[0], d[0]} and again.matched == frozenset()
    assert again.unaccounted == again.fenced == frozenset()


# --- a row held by another claim does not abort the claim; a fenced row does (#5723 finding 1) -----

#: The body each row carries. No log record may hold it.
_BODY = "BODY-SENTINEL"
#: The words the WARNING for a row left to another claim carries.
_LEFT = "in flight under another claim's stamp; left to that claim"


async def _four_rows(store: MessageStore, tmp_path: pathlib.Path) -> list[str]:
    """Four rows on one outbound lane, each tried twice already; their ids, oldest first."""
    await store.enqueue_message(
        channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"{_BODY}-{k}") for k in range(4)]
    )
    _start_at_two_attempts(tmp_path)
    return [
        str(i)
        for (i,) in _side(
            tmp_path / "claim.db",
            "SELECT id FROM queue WHERE destination_name=? ORDER BY rowid",
            (_DEST,),
        )
    ]


def _restamping_opener(
    store: MessageStore, db: pathlib.Path, *, fails: str, restamp: str
) -> Callable[[Any], Any]:
    """An opener that, on row ``fails``, first re-stamps row ``restamp`` from a side connection,
    as another claim of that row would (still in flight, another ``updated_at``), then raises an
    engine error."""
    real = store._outbox_item_from_row

    async def opener(row: Any) -> Any:
        if row["id"] == fails:
            _side(db, "UPDATE queue SET updated_at=updated_at+1.0 WHERE id=?", (restamp,))
            raise TypeError(_SECRET)
        return await real(row)

    return opener


def _queue_state(db: pathlib.Path) -> dict[str, tuple[str, int, float, float]]:
    """Each row's ``(status, attempts, next_attempt_at, updated_at)``, by id."""
    return {
        str(i): (str(s), int(a), float(n), float(u))
        for i, s, a, n, u in _side(
            db,
            "SELECT id, status, attempts, next_attempt_at, updated_at FROM queue"
            " WHERE destination_name=?",
            (_DEST,),
        )
    }


def _left_warnings(caplog: pytest.LogCaptureFixture, row_id: str) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.levelno == logging.WARNING and row_id in r.getMessage()]


def _assert_no_body_logged(caplog: pytest.LogCaptureFixture) -> None:
    formatter = logging.Formatter()
    assert not any(_BODY in formatter.format(r) for r in caplog.records)


async def _fifo_claim_meets_a_restamped_tail(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[MessageStore, list[str], list[OutboxItem], list[tuple[str, float]], float, float]:
    """A FIFO batch claim of four rows whose opener raises an engine error on row 2, after another
    claim re-stamped row 3. Returns the store, the ids, the items, the held refs, and the clock
    read before and after the claim."""
    store, _cipher = await _open(tmp_path, 0)
    try:
        ids = await _four_rows(store, tmp_path)
        opener = _restamping_opener(store, tmp_path / "claim.db", fails=ids[2], restamp=ids[3])
        monkeypatch.setattr(store, "_outbox_item_from_row", opener)
        held: list[tuple[str, float]] = []
        before = time.time()
        items = await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=10, held_out=held)
    except BaseException:
        await store.close()
        raise
    return store, ids, items, held, before, time.time()


async def test_a_fifo_claim_leaves_a_tail_row_another_claim_holds_and_returns_its_prefix(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Finding 1, test 1: the claim returns rows 0 and 1 and does not raise. Row 2 is set aside
    with its attempt undone; row 3, which another claim re-stamped, is left exactly as that claim
    left it, and one WARNING names it. No log record holds a body."""
    caplog.set_level(logging.WARNING)
    store, ids, items, held, before, after = await _fifo_claim_meets_a_restamped_tail(
        tmp_path, monkeypatch
    )
    try:
        assert [i.payload for i in items] == [f"{_BODY}-0", f"{_BODY}-1"]
        stamp = held[0][1]
        state = _queue_state(tmp_path / "claim.db")
        status, attempts, due, _updated = state[ids[2]]
        assert (status, attempts) == ("pending", 2)
        assert before + TRANSIENT_OPEN_BACKOFF_SECONDS <= due
        assert due <= after + TRANSIENT_OPEN_BACKOFF_SECONDS
        status, attempts, _due, updated = state[ids[3]]
        assert (status, attempts, updated) == ("inflight", 3, stamp + 1.0)
        left = _left_warnings(caplog, ids[3])
        assert len(left) == 1 and _LEFT in left[0].getMessage()
        _assert_no_body_logged(caplog)
    finally:
        await store.close()


async def test_the_prefix_a_fifo_claim_returns_is_still_its_own(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 1, test 5: after the claim above, rows 0 and 1 are still in flight under the
    claim's own stamp, and they are the rows it returned, so none is stranded."""
    store, ids, items, held, _before, _after = await _fifo_claim_meets_a_restamped_tail(
        tmp_path, monkeypatch
    )
    try:
        assert [i for i, _s in held] == ids
        stamp = held[0][1]
        assert [i.id for i in items] == ids[:2]
        assert all(i.claim_stamp == stamp for i in items)
        state = _queue_state(tmp_path / "claim.db")
        for rid in ids[:2]:
            status, attempts, _due, updated = state[rid]
            assert (status, attempts, updated) == ("inflight", 3, stamp)
    finally:
        await store.close()


async def test_an_unordered_claim_leaves_a_row_another_claim_holds_and_returns_the_rest(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Finding 1, test 2: ``claim_ready``, whose opener raises an engine error on row 1 after
    another claim re-stamped that row. The claim returns every other row and does not raise; row
    1 stays as the other claim left it, and one WARNING names it."""
    caplog.set_level(logging.WARNING)
    store, _cipher = await _open(tmp_path, 0)
    try:
        ids = await _four_rows(store, tmp_path)
        db = tmp_path / "claim.db"
        opener = _restamping_opener(store, db, fails=ids[1], restamp=ids[1])
        monkeypatch.setattr(store, "_outbox_item_from_row", opener)
        held: list[tuple[str, float]] = []
        items = await store.claim_ready(10, destination_name=_DEST, held_out=held)
        assert sorted(i.id for i in items) == sorted([ids[0], ids[2], ids[3]])
        stamp = held[0][1]
        status, attempts, _due, updated = _queue_state(db)[ids[1]]
        assert (status, attempts, updated) == ("inflight", 3, stamp + 1.0)
        left = _left_warnings(caplog, ids[1])
        assert len(left) == 1 and _LEFT in left[0].getMessage()
        _assert_no_body_logged(caplog)
    finally:
        await store.close()


def _engine_error_at(backend: str, row_id: str) -> Callable[..., Any]:
    """An opener for ``backend`` that raises an engine error on ``row_id`` and opens the rest."""

    def opened(r: Any, *_a: Any) -> Any:
        if r["id"] == row_id:
            raise TypeError(_SECRET)
        return "body" if backend == "sqlserver" else OutboxItem.from_row(r, "body")

    return opened


@_SERVER
@_SERVER_CLAIMS
async def test_a_server_claim_leaves_a_row_another_claim_holds_and_returns(
    backend: str, which: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Finding 1, tests 1 and 2 on the offline server fakes: the set-aside report names the last
    set-aside ref ``unaccounted``. The claim does not raise, returns every opened row ahead of the
    failing one (FIFO) or every other row (``claim_ready``), and one WARNING names that ref."""
    store = _server_store(backend, [])
    writes = _Writes()
    store.dead_letter_now = writes.dead_letter_now
    store.record_audit = writes.record_audit
    ids = _prepare(backend, which, store)
    fails = ids[0] if which == "claim_next_fifo" else ids[1]
    monkeypatch.setattr(store, _open_attr(backend), _engine_error_at(backend, fails))
    left_to_other: list[str] = []

    async def unaccounted(refs: Any, *, until: float, now: float | None = None) -> RependReport:
        *mine, (other, _stamp) = refs
        left_to_other.append(other)
        return RependReport(matched=frozenset(i for i, _s in mine), unaccounted=frozenset({other}))

    monkeypatch.setattr(store, "repend_held", unaccounted)
    caplog.set_level(logging.WARNING)
    held: list[tuple[str, float]] = []
    got = await _server_claim(which, store, held)
    if which == "claim_next_fifo":
        assert got is None
    elif which == "claim_ready":
        assert [i.id for i in got] == [ids[0], ids[2]]
    else:
        assert [i.id for i in got] == [ids[0]]
    assert [i for i, _s in held] == ids
    assert len(left_to_other) == 1
    left = _left_warnings(caplog, left_to_other[0])
    assert len(left) == 1 and _LEFT in left[0].getMessage()


@_SERVER
@_SERVER_CLAIMS
@pytest.mark.parametrize("outcome", ["fenced", "write-fails"])
async def test_a_server_claim_escapes_bare_on_a_fenced_row_or_a_failed_set_aside_write(
    backend: str, which: str, outcome: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Finding 1, tests 3 and 4: a set-aside report naming a ``fenced`` ref, or a set-aside write
    that raises a store error, escapes the claim bare (no cause, no context): a bare
    ``QueueOpenFault`` for the fenced ref, the store error itself for the write. The claim returns
    no items, and ``held_out`` names every claimed ref."""
    store = _server_store(backend, [])
    writes = _Writes()
    store.dead_letter_now = writes.dead_letter_now
    store.record_audit = writes.record_audit
    ids = _prepare(backend, which, store)
    monkeypatch.setattr(store, _open_attr(backend), _engine_error_at(backend, ids[0]))
    store_error = OSError("disk I/O error")

    async def fenced(refs: Any, *, until: float, now: float | None = None) -> RependReport:
        return RependReport(fenced=frozenset(i for i, _s in refs))

    async def failing(*_a: Any, **_kw: Any) -> RependReport:
        raise store_error

    monkeypatch.setattr(store, "repend_held", fenced if outcome == "fenced" else failing)
    held: list[tuple[str, float]] = []
    got: Any = "nothing returned"
    with pytest.raises(Exception) as raised:  # noqa: PT011 -- the type is asserted exactly below
        got = await _server_claim(which, store, held)
    if outcome == "fenced":
        assert type(raised.value) is QueueOpenFault
    else:
        assert raised.value is store_error
    assert raised.value.__cause__ is None and raised.value.__context__ is None
    assert got == "nothing returned"
    assert [i for i, _s in held] == ids


class _RecordingPgConn(_PgConn):
    """A :class:`_PgConn` that claims nothing and records each ``fetch``'s statement and args."""

    def __init__(self) -> None:
        super().__init__([])
        self.fetched: list[tuple[Any, ...]] = []

    async def fetch(self, *a: Any) -> list[dict[str, Any]]:
        self.fetched.append(a)
        return []


async def test_the_postgres_pooled_claim_writes_a_claim_stamp() -> None:
    """``claim_fifo_heads`` on Postgres writes ``updated_at`` as a claim stamp, as SQLite does,
    never the raw ``now``: two claims given the same ``now`` write different values, and the
    not-due cutoff stays ``now``. A raw ``now`` equal to an earlier claim's stamp would read as
    that claim's, and its holder's put-back would take a row this claim holds."""
    store = _server_store("postgres", [])
    conn = _RecordingPgConn()
    store._timed_acquire = lambda: contextlib.nullcontext(conn)
    at = 1000.0
    for _ in range(2):
        await store.claim_fifo_heads("ingress", [_LANE], now=at)
    (sql, *first), (_sql, *second) = conn.fetched
    assert "updated_at=$9" in sql and "updated_at=$4" not in sql
    assert first[3] == second[3] == at  # $4, the not-due cutoff
    assert at <= first[8] < second[8]  # $9, the stamp


class _RecordingMsCursor:
    """A SQL Server cursor that claims nothing and records each statement and its arguments."""

    def __init__(self) -> None:
        self.executed: list[tuple[str, tuple[Any, ...]]] = []
        self.description: list[tuple[str]] | None = None

    async def execute(self, sql: str, params: Any = ()) -> None:
        self.executed.append((sql, tuple(params)))
        self.description = [("keep_id",), ("id",), ("channel_id",)]

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return []


def _pooled_ms_store(*, proc: bool) -> tuple[Any, _RecordingMsCursor]:
    """A SQL Server store with no pool whose pooled claim runs the ad-hoc batch, or with ``proc``
    the versioned proc's ``{CALL}``, on a cursor that records what it is sent."""
    from messagefoundry.store.sqlserver import SqlServerStore  # noqa: PLC0415

    store: Any = SqlServerStore.__new__(SqlServerStore)
    cur = _RecordingMsCursor()
    store._acquire = lambda: contextlib.nullcontext(_MsConn())
    store._cursor = lambda _conn: contextlib.nullcontext(cur)

    async def commit(_conn: Any) -> None:
        return None

    store._commit = commit
    store._leader_epoch = None
    store._lease_key = None
    store._fifo_claim_fold_reset = False
    store._fifo_claim_proc = proc
    store._claim_proc_effective = proc
    store._claim_proc_schema = "[dbo]" if proc else None
    store._claim_proc_input_sizes = None
    store._claim_proc_setinputsizes_warned = True
    store._fifo_claim_prepared = False
    store._claim_prepared_effective = False
    return store, cur


@pytest.mark.parametrize("path", ["batch", "proc"])
async def test_the_sqlserver_pooled_claim_writes_a_claim_stamp(path: str) -> None:
    """``claim_fifo_heads`` on SQL Server writes ``updated_at`` as a claim stamp, bound apart from
    the not-due cutoff, on the ad-hoc batch and on the proc's ``{CALL}``: two claims given the same
    ``now`` bind the same cutoff and two different stamps (BACKLOG #5723, option (a))."""
    store, cur = _pooled_ms_store(proc=path == "proc")
    at = 1000.0
    for _ in range(2):
        await store.claim_fifo_heads("ingress", [_LANE], now=at)
    claims = [(s, a) for s, a in cur.executed if not s.startswith("SET LOCK_TIMEOUT -1")]
    (sql, first), (_sql, second) = claims
    assert first[0] == second[0] == at  # @now, the not-due cutoff
    if path == "batch":
        assert "@stamp FLOAT = ?" in sql
        assert "updated_at = COALESCE(@stamp, @now)" in sql
        stamp_at = 5  # declared right after @inflight, ahead of the lane list
    else:
        assert sql.count("?") == 10
        stamp_at = 9  # the proc's last parameter
    assert at <= first[stamp_at] < second[stamp_at]


def test_the_sqlserver_claim_texts_bind_the_stamp_apart_from_the_cutoff() -> None:
    """The called v2 procs and the prepared text take ``@stamp`` for ``updated_at`` only; the
    not-due cutoff stays ``@now``. A ``NULL`` stamp, from a caller that does not bind one, falls
    back to ``@now``. The retained ``_v1`` bodies keep the bytes they shipped with."""
    import messagefoundry.store.sqlserver as ss  # noqa: PLC0415

    for name, col in ((ss._CLAIM_PROC_CID, "channel_id"), (ss._CLAIM_PROC_DST, "destination_name")):
        body = ss._claim_proc_body(name, col)
        assert "@fold_reset BIT = 0, @stamp FLOAT = NULL AS" in body
        assert "updated_at = COALESCE(@stamp, @now)," in body
        assert "IIF(h.next_attempt_at <= @now, 1, 0)" in body
        assert "q.next_attempt_at <= @now" in body
    for name, col in ss._RETAINED_CLAIM_PROCS:
        assert "@stamp" not in ss._claim_proc_body(name, col)
    assert "@leader_epoch BIGINT = ?, @stamp FLOAT = ?;" in ss._PREPARED_CLAIM_SQL
    assert ss._PREPARED_CLAIM_SQL.count("?") == 9
