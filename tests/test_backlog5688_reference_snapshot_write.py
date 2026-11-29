# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5688: writing a reference snapshot reserves its AES-GCM invocations first, encrypts off
the event loop, and serializes overlapping writers of one set so none leaves orphan rows.

* **Reservation (ASVS 11.3.4).** The snapshot is one burst of encrypts. The persisted per-key total
  must lead every one of them, so it is reserved before the first, as the at-open seal and the
  attachment put already do. Without it an unclean exit right after a large sync under-counts.
* **Off the loop.** The JSON encoding and the AES-GCM calls are O(rows); run inline they held the
  event loop for the whole snapshot.
* **Overlapping writers.** Two processes on one store (engine shards, a former leader) can write
  the same set at once, and the in-process keyed lock in ``reference_sync`` does not order them.
  Under READ COMMITTED (Postgres) or RCSI (SQL Server) the second writer's DELETE does not see the
  first's uncommitted rows, so both inserts survive and one version's rows are orphaned. Each
  backend now takes a per-set transaction-scoped lock before its DELETE: first on Postgres, and on
  SQL Server after a one-row read that opens the transaction the applock needs.

Postgres and SQL Server are checked WITHOUT a database, against fakes that model only what the
claim needs: committed rows, a transaction's own pending writes, a DELETE that sees committed rows
only, and a named lock held until commit or rollback. The live-server legs are not exercised here.
"""

from __future__ import annotations

import asyncio
import threading
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.config.settings import StoreSettings
from messagefoundry.store import MessageStore, crypto, gcm_bound, row_seal
from messagefoundry.store.crypto import AesGcmCipher, IdentityCipher, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore

_ROWS = {f"k{i}": {"code": f"C{i}"} for i in range(30)}


def _aes() -> AesGcmCipher:
    cipher = make_cipher(generate_key())
    assert isinstance(cipher, AesGcmCipher)
    return cipher


def _record_encrypt_threads(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Patch ``AesGcmCipher.encrypt`` to record the thread of every reference-cell encrypt."""
    threads: list[int] = []
    real = AesGcmCipher.encrypt

    def spy(self: AesGcmCipher, plaintext: str, *, aad: bytes | None = None) -> str:
        if aad is not None and aad.startswith(crypto.cell_aad("reference", "value")):
            threads.append(threading.get_ident())
        return real(self, plaintext, aad=aad)

    monkeypatch.setattr(AesGcmCipher, "encrypt", spy)
    return threads


# --- SQLite ----------------------------------------------------------------------------------------


async def test_sqlite_snapshot_reserves_its_invocations_before_encrypting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A small block, so a 30-row snapshot outruns it the way a real one outruns 2**16.
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "ref.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    try:
        before = cipher.cumulative_invocations()
        await store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
        assert cipher.cumulative_invocations() - before >= len(_ROWS)
        # WITHOUT closing: what an unclean exit right after the sync would leave behind.
        persisted = await store.cipher_invocations(cipher.active_key_id)
        assert persisted >= cipher.cumulative_invocations(), (
            "the persisted AES-GCM total trails the snapshot's encrypts"
        )
        assert dict(store.reference_view()["codes"]) == _ROWS
    finally:
        await store.close()


async def test_sqlite_snapshot_encrypts_off_the_event_loop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "ref.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    try:
        threads = _record_encrypt_threads(monkeypatch)
        loop_thread = threading.get_ident()
        await store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
        assert len(threads) == len(_ROWS)
        assert loop_thread not in threads, "a reference cell was encrypted on the event loop"
    finally:
        await store.close()


async def test_sqlite_snapshot_reservation_keeps_the_checkpoint_lock_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The reservation must take the writer lock before the bound's pass lock, as the checkpoint
    does (BACKLOG #5608). Taking the pass lock first and then queueing on the writer lock behind a
    checkpoint that holds the writer lock and waits on the pass lock wedges both for good."""
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "ref.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    try:
        for i in range(8):  # spend the reserve, so both the checkpoint and the write must add
            cipher.encrypt("synthetic", aad=crypto.cell_aad("t", "c", str(i)))
        await store._lock.acquire()
        checkpoint = asyncio.create_task(store.checkpoint_cipher_invocations())
        for _ in range(5):
            await asyncio.sleep(0)
        write = asyncio.create_task(
            store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
        )
        for _ in range(5):
            await asyncio.sleep(0)
        store._lock.release()
        done, pending = await asyncio.wait({checkpoint, write}, timeout=5)
        for task in pending:
            task.cancel()
        assert not pending, "the snapshot's reservation and a checkpoint deadlocked"
        for task in done:
            task.result()
    finally:
        await store.close()


async def _hydrated(adds: list[int]) -> tuple[AesGcmCipher, gcm_bound.AddInvocations]:
    cipher = _aes()

    async def add(key_id: str, count: int) -> int:
        adds.append(count)
        return 1_000_000 + count

    await gcm_bound.checkpoint_invocations(cipher, add)  # hydrate, so a settle has work
    return cipher, add


async def test_a_settlement_waits_for_a_cancelled_burst_s_worker() -> None:
    """A cancelled caller returns at once, but its worker keeps encrypting, so a settlement must
    still wait for the worker rather than square the bound under it."""
    adds: list[int] = []
    cipher, add = await _hydrated(adds)
    started = threading.Event()
    release = threading.Event()
    finished: list[bool] = []

    def work() -> None:
        started.set()
        release.wait(5)
        finished.append(True)

    burst = await gcm_bound.reserve_off_loop_burst(cipher, add, 1, work)
    task = asyncio.create_task(row_seal.cipher_bulk_off_loop(cipher, burst))
    while not started.is_set():
        await asyncio.sleep(0.01)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, timeout=5)
    settle = asyncio.create_task(gcm_bound.checkpoint_invocations(cipher, add, settle=True))
    await asyncio.sleep(0.1)
    assert not settle.done(), "the settlement ran while the cancelled burst's worker still ran"
    release.set()
    await asyncio.wait_for(settle, timeout=5)
    assert finished == [True]
    assert adds[-1] < 0, "the settlement did not refund the unspent reserve"


async def test_a_started_burst_holds_the_settlement_when_its_future_ends_first() -> None:
    """A shutdown that cancels every task cancels the future awaiting a worker too, and that does
    not stop the thread: the settlement must still wait for the worker."""
    adds: list[int] = []
    cipher, add = await _hydrated(adds)
    release = threading.Event()
    burst = await gcm_bound.reserve_off_loop_burst(cipher, add, 1, lambda: release.wait(5))
    worker = asyncio.ensure_future(asyncio.to_thread(burst.run))
    await asyncio.sleep(0.05)  # the worker has started run()
    ended: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    ended.cancel()
    burst.on_done(ended)
    settle = asyncio.create_task(gcm_bound.checkpoint_invocations(cipher, add, settle=True))
    await asyncio.sleep(0.1)
    assert not settle.done(), "the settlement ran while a started worker still ran"
    release.set()
    await asyncio.wait_for(settle, timeout=5)
    await worker


async def test_an_abandoned_burst_releases_the_settlement_and_never_encrypts() -> None:
    """A call cancelled before any worker started it releases the settlement, and refuses to run
    if a worker reaches it after all, so no encrypt happens behind a settled bound."""
    adds: list[int] = []
    cipher, add = await _hydrated(adds)
    ran: list[bool] = []
    burst = await gcm_bound.reserve_off_loop_burst(cipher, add, 1, lambda: ran.append(True))
    ended: asyncio.Future[None] = asyncio.get_running_loop().create_future()
    ended.cancel()
    burst.on_done(ended)
    await asyncio.wait_for(gcm_bound.checkpoint_invocations(cipher, add, settle=True), timeout=5)
    with pytest.raises(RuntimeError, match="abandoned"):
        burst.run()
    assert ran == []


async def test_a_covered_burst_does_not_start_inside_a_settlement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A snapshot whose reserve already covers it takes no writer lock, but it still registers
    under the pass lock, so it waits for a settlement holding that lock rather than spend the
    reserve the settlement is refunding."""
    cipher = _aes()
    store = await MessageStore.open(
        tmp_path / "ref.db", cipher=cipher, audit_mac_key=cipher.audit_mac_key()
    )
    try:
        assert not cipher.invocation_reserve_shortfall(len(_ROWS)), "the reserve must cover it"
        threads = _record_encrypt_threads(monkeypatch)
        lock = gcm_bound._pass_lock(cipher)
        await lock.acquire()  # stands in for a settlement mid-add
        try:
            write = asyncio.create_task(
                store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
            )
            await asyncio.sleep(0.2)
            assert threads == [], "the burst encrypted while a settlement held the pass lock"
        finally:
            lock.release()
        await asyncio.wait_for(write, timeout=10)
        assert len(threads) == len(_ROWS)
    finally:
        await store.close()


# --- Postgres (offline) ----------------------------------------------------------------------------


class _Db:
    """The shared ``reference`` / ``reference_version`` state, plus named locks held to commit."""

    def __init__(self) -> None:
        self.rows: set[tuple[str, str, str]] = set()  # committed (name, version, key)
        self.versions: dict[str, str] = {}
        self.locks: dict[Any, asyncio.Lock] = {}
        self.inserts_one_by_one = 0
        self.batches: list[int] = []  # rows per executemany
        self.isolations: list[Any] = []
        #: Set on a transaction to hold its commit until released, so another can overlap it.
        self.hold: asyncio.Event | None = None
        self.held = asyncio.Event()


class _Txn:
    def __init__(self, db: _Db) -> None:
        self.db = db
        self.deleted: set[tuple[str, str, str]] = set()
        self.inserted: set[tuple[str, str, str]] = set()
        self.version: tuple[str, str] | None = None
        self.locks: list[asyncio.Lock] = []

    async def lock(self, key: Any) -> None:
        lock = self.db.locks.setdefault(key, asyncio.Lock())
        await lock.acquire()
        self.locks.append(lock)

    def delete(self, name: str) -> None:
        # READ COMMITTED / RCSI: another transaction's uncommitted inserts are not visible.
        self.deleted |= {r for r in self.db.rows if r[0] == name}
        self.inserted = {r for r in self.inserted if r[0] != name}

    async def commit(self) -> None:
        hold = self.db.hold
        if hold is not None:
            self.db.hold = None
            self.db.held.set()
            await hold.wait()
        self.db.rows = (self.db.rows - self.deleted) | self.inserted
        if self.version is not None:
            self.db.versions[self.version[0]] = self.version[1]
        self.release()

    def release(self) -> None:
        for lock in self.locks:
            lock.release()
        self.locks.clear()


class _PgConn:
    def __init__(self, db: _Db) -> None:
        self.db = db
        self.txn = _Txn(db)

    @asynccontextmanager
    async def transaction(self, *, isolation: Any = None, **_: Any) -> AsyncIterator[None]:
        self.db.isolations.append(isolation)
        try:
            yield
        except BaseException:
            self.txn.release()
            raise
        await self.txn.commit()

    async def execute(self, sql: str, *args: Any, **_: Any) -> str:
        if "pg_advisory_xact_lock" in sql:
            await self.txn.lock(args)
        elif sql.startswith("DELETE FROM reference "):
            self.txn.delete(args[0])
        elif sql.startswith("INSERT INTO reference_version"):
            self.txn.version = (args[0], args[1])
        elif sql.startswith("INSERT INTO reference "):
            self.db.inserts_one_by_one += 1
            self.txn.inserted.add((args[0], args[1], args[2]))
        else:
            raise AssertionError(sql)
        await asyncio.sleep(0)  # a round trip: let an overlapping writer run
        return ""

    async def executemany(self, sql: str, rows: list[tuple[Any, ...]], **_: Any) -> None:
        assert sql.startswith("INSERT INTO reference "), sql
        self.db.batches.append(len(rows))
        self.txn.inserted |= {(n, v, k) for n, v, k, _value in rows}
        await asyncio.sleep(0)


def _pg_store(db: _Db, cipher: Any) -> PostgresStore:
    store = object.__new__(PostgresStore)
    store._settings = SimpleNamespace(db_schema=None)  # type: ignore[assignment]
    store._cipher = cipher
    store._reference_cache = {}
    store._reference_versions = {}

    @asynccontextmanager
    async def acquire(*_: Any, **__: Any) -> AsyncIterator[_PgConn]:
        yield _PgConn(db)

    store._timed_acquire = acquire  # type: ignore[method-assign]
    return store


def _no_orphans(db: _Db, name: str) -> None:
    active = db.versions[name]
    stray = {v for n, v, _k in db.rows if n == name and v != active}
    assert not stray, f"rows of superseded versions {sorted(stray)} survive beside {active!r}"


async def _overlapping_writes(write: Callable[[str], Any], db: _Db) -> None:
    """Hold the first writer's commit until the second writer has had every chance to run."""
    hold = asyncio.Event()
    db.hold = hold
    first = asyncio.create_task(write("v1"))
    await asyncio.wait_for(db.held.wait(), 5)
    second = asyncio.create_task(write("v2"))
    for _ in range(50):
        await asyncio.sleep(0)
    hold.set()
    await asyncio.wait_for(asyncio.gather(first, second), 5)


async def test_postgres_overlapping_snapshots_leave_no_orphan_rows() -> None:
    db = _Db()
    store = _pg_store(db, IdentityCipher())

    async def write(version: str) -> None:
        rows = {f"{version}-k{i}": i for i in range(3)}
        await store.write_reference_snapshot(name="codes", version=version, rows=rows)

    await _overlapping_writes(write, db)
    _no_orphans(db, "codes")


async def test_postgres_snapshot_inserts_in_one_batch() -> None:
    db = _Db()
    store = _pg_store(db, IdentityCipher())
    await store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
    assert db.inserts_one_by_one == 0
    assert len(db.rows) == len(_ROWS)
    assert dict(store.reference_view()["codes"]) == _ROWS
    # READ COMMITTED pinned, so the DELETE after the lock wait sees a rival's commit.
    assert db.isolations == ["read_committed"]


async def test_postgres_snapshot_inserts_a_large_set_in_chunks() -> None:
    db = _Db()
    store = _pg_store(db, IdentityCipher())
    rows = {f"k{i}": i for i in range(2001)}
    await store.write_reference_snapshot(name="codes", version="v1", rows=rows)
    assert db.batches == [1000, 1000, 1]
    assert {k for _n, _v, k in db.rows} == set(rows)


async def test_postgres_snapshot_reserves_first_and_encrypts_off_the_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(crypto, "_GCM_RESERVE_BLOCK", 8)
    monkeypatch.setattr(crypto, "_GCM_RESERVE_REFILL_AT", 4)
    db = _Db()
    cipher = _aes()
    store = _pg_store(db, cipher)
    persisted = 0
    spent_at_add: list[int] = []

    async def add(key_id: str, count: int) -> int:
        nonlocal persisted
        spent_at_add.append(cipher.cumulative_invocations())
        persisted += count
        return persisted

    store.add_cipher_invocations = add  # type: ignore[method-assign]
    threads = _record_encrypt_threads(monkeypatch)
    await store.write_reference_snapshot(name="codes", version="v1", rows=_ROWS)
    assert len(threads) == len(_ROWS)
    assert threading.get_ident() not in threads, "a reference cell was encrypted on the loop"
    assert spent_at_add and spent_at_add[0] == 0, "no reservation came before the first encrypt"
    assert persisted >= cipher.cumulative_invocations()


# --- SQL Server (offline) --------------------------------------------------------------------------


class _SsConn:
    def __init__(self, db: _Db) -> None:
        self.txn = _Txn(db)
        self.opened = False  # whether a table statement has opened the transaction

    async def commit(self) -> None:
        await self.txn.commit()

    async def rollback(self) -> None:
        self.txn.release()


class _SsCursor:
    def __init__(self, conn: _SsConn) -> None:
        self.conn = conn
        self._one: Any = None

    async def execute(self, sql: str, params: Any = ()) -> None:
        txn = self.conn.txn
        self._one = None
        if "sp_getapplock" in sql:
            # As the real pool: a batch of SET/DECLARE/EXEC opens no transaction, so an applock
            # with no table statement before it has no transaction to attach to.
            if not self.conn.opened:
                self._one = (-999,)
            else:
                await txn.lock(params[0])
                self._one = (0,)
        elif sql.startswith("SELECT TOP (1) name FROM reference_version"):
            self.conn.opened = True
        elif sql.startswith("DELETE FROM reference "):
            txn.delete(params[0])
        elif sql.startswith("INSERT INTO reference "):
            txn.inserted.add((params[0], params[1], params[2]))
        elif sql.startswith("MERGE reference_version"):
            txn.version = (params[0], params[1])
        else:
            raise AssertionError(sql)
        await asyncio.sleep(0)

    async def fetchone(self) -> Any:
        return self._one

    async def fetchall(self) -> list[Any]:
        return []


def _ss_store(db: _Db) -> SqlServerStore:
    store = object.__new__(SqlServerStore)
    store._settings = StoreSettings()
    store._cipher = IdentityCipher()
    store.committed_txns = 0
    store._reference_cache = {}
    store._reference_versions = {}

    @asynccontextmanager
    async def acquire(*_: Any, **__: Any) -> AsyncIterator[_SsConn]:
        yield _SsConn(db)

    @asynccontextmanager
    async def cursor(conn: _SsConn) -> AsyncIterator[_SsCursor]:
        yield _SsCursor(conn)

    store._acquire = acquire  # type: ignore[method-assign]
    store._cursor = cursor  # type: ignore[method-assign]
    return store


async def test_sqlserver_overlapping_snapshots_leave_no_orphan_rows() -> None:
    db = _Db()
    store = _ss_store(db)

    async def write(version: str) -> None:
        rows = {f"{version}-k{i}": i for i in range(3)}
        await store.write_reference_snapshot(name="codes", version=version, rows=rows)

    await _overlapping_writes(write, db)
    _no_orphans(db, "codes")


async def test_sqlserver_names_equal_up_to_trailing_spaces_share_one_lock() -> None:
    # SQL Server compares the name column without trailing spaces, so both names are one row set.
    db = _Db()
    store = _ss_store(db)
    await store.write_reference_snapshot(name="codes", version="v1", rows={"k": 1})
    await store.write_reference_snapshot(name="codes  ", version="v2", rows={"k": 2})
    assert len(db.locks) == 1, sorted(db.locks)
