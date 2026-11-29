# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5733: the purge's pointer update carries the age predicate, runs on a zero-row delete,
evicts only what it marked, and runs under the per-set lock a sync of the same set takes.

The server-backend cases run the real ``purge_reference_snapshots`` (and the real
``write_reference_snapshot`` for the lock order) against a small in-memory model of the two
tables, with no database. The model applies the predicates the SQL text states and records the
order of statements. It does NOT model locking or isolation, so it proves the lock is taken before
the DELETE, not that the server serializes on it. The live tests
``test_purge_reference_snapshots_marks_aged_orphans_and_spares_fresh_ones`` in
``tests/test_sqlserver_store.py`` and ``tests/test_postgres_store.py`` run the statements on a
real server, so they cover that the statements parse, the lock is granted, and ``OUTPUT`` and
``RETURNING`` return the new version. No test races a sync against a purge, so nothing here or
there proves the lock serializes the two.
"""

from __future__ import annotations

import types
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.store.base import StoreAcquireTimeout
from messagefoundry.store.pool_metrics import AcquireWaitHistogram
from messagefoundry.store.postgres import _LOCK_CLASS_REFERENCE, PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore, _reference_lock
from messagefoundry.store.store import MessageStore
from tests.test_reference_sets import _seed

CUTOFF = 1000.0
AGED = 10.0
FRESH = 5000.0


class _Model:
    """The ``reference`` and ``reference_version`` rows for one set, plus a statement log."""

    def __init__(self, *, version: str = "v1", synced_at: float = AGED, rows: int = 1) -> None:
        self.version = version
        self.synced_at = synced_at
        self.rows = rows
        self.commits = 0
        self.lock_busy = False
        self.rollbacks = 0
        self.before_update: Callable[[], None] | None = None
        self.after_update: Callable[[], None] | None = None
        self.isolation: str | None = None
        self.in_txn = False
        self.log: list[str] = []

    def select(self) -> list[str]:
        return ["orphan"] if self.synced_at < CUTOFF else []

    def lock(self, key: str) -> bool:
        self.log.append(f"LOCK {key}")
        return not self.lock_busy

    def delete(self) -> int:
        self.log.append("DELETE")
        if not self.synced_at < CUTOFF:
            return 0
        count, self.rows = self.rows, 0
        return count

    def update(self, sql: str, params: Sequence[Any]) -> str | None:
        """Apply the pointer UPDATE. An age predicate counts only if the statement states one, and
        it compares against the cutoff the statement actually bound."""
        if self.before_update is not None:
            self.before_update()
        self.log.append("UPDATE")
        new: str | None = None
        aged = "synced_at <" not in sql or self.synced_at < params[1]
        if aged and not self.version.startswith("purged:"):
            self.version = new = f"purged:{self.version}"
        if self.after_update is not None:
            self.after_update()
        return new


class _PgTxn:
    def __init__(self, model: _Model, isolation: str | None) -> None:
        self._model = model
        self._isolation = isolation

    async def __aenter__(self) -> None:
        self._model.isolation = self._isolation
        self._model.in_txn = True

    async def __aexit__(self, *exc: object) -> None:
        self._model.in_txn = False
        if exc[0] is None:
            self._model.commits += 1
        else:
            self._model.rollbacks += 1


class _PgConn:
    def __init__(self, model: _Model) -> None:
        self._model = model

    def transaction(self, *, isolation: str | None = None) -> _PgTxn:
        return _PgTxn(self._model, isolation)

    async def execute(self, sql: str, *args: Any) -> str:
        assert self._model.in_txn, "every statement runs inside the per-set transaction"
        if sql.startswith("SELECT pg_advisory_xact_lock"):
            if not self._model.lock(f"{args[0]}:{args[1]}"):
                raise TimeoutError("synthetic lock wait past command_timeout")
            return "SELECT 1"
        if sql.startswith("DELETE FROM reference WHERE name=$1"):  # write_reference_snapshot
            self._model.log.append("SYNC DELETE")
            return "DELETE 0"
        if sql.startswith("INSERT"):
            self._model.log.append("SYNC WRITE")
            return "INSERT 0 1"
        assert sql.startswith("DELETE"), "the pointer UPDATE must read back through fetchval"
        return f"DELETE {self._model.delete()}"

    async def fetchval(self, sql: str, *args: Any) -> str | None:
        assert self._model.in_txn, "the pointer UPDATE runs in the DELETE's transaction"
        return self._model.update(sql, args)

    async def fetch(self, _sql: str, *_args: Any) -> list[dict[str, str]]:
        return [{"name": n} for n in self._model.select()]


class _PgPool:
    """Serves the borrow. A read, DELETE or UPDATE run on the pool itself, outside any bounded
    borrow, is applied too and logged as such, so a test can see where it ran."""

    def __init__(self, model: _Model) -> None:
        self._model = model

    async def fetch(self, _sql: str, *_args: Any) -> list[dict[str, str]]:
        self._model.log.append("POOL")
        return [{"name": n} for n in self._model.select()]

    async def execute(self, sql: str, *args: Any) -> str:
        self._model.log.append("POOL")
        if sql.startswith("DELETE"):
            return f"DELETE {self._model.delete()}"
        return "UPDATE 1" if self._model.update(sql, args) else "UPDATE 0"

    async def acquire(self) -> _PgConn:
        return _PgConn(self._model)

    async def release(self, _conn: object) -> None:
        return None


class _MsCursor:
    def __init__(self, model: _Model) -> None:
        self._model = model
        # A rowcount that never matches, so only a count read from OUTPUT passes.
        self.rowcount = -1
        self._rows: list[tuple[Any, ...]] = []

    async def execute(self, sql: str, params: Sequence[Any] = ()) -> None:
        if "sp_getapplock" in sql:
            self._rows = [(0,)] if self._model.lock(str(params[0])) else [(-1,)]
        elif sql.startswith("SELECT TOP (1) version FROM reference_version"):
            self._model.log.append("OPEN")
            self._rows = []
        elif sql.startswith("SELECT"):
            self._rows = [(n,) for n in self._model.select()]
        elif sql.startswith("DELETE FROM reference WHERE name=?"):  # write_reference_snapshot
            self._model.log.append("SYNC DELETE")
            self._rows = []
        elif sql.startswith(("INSERT", "MERGE")):
            self._model.log.append("SYNC WRITE")
            self._rows = []
        elif sql.startswith("DELETE"):
            count = self._model.delete()
            self._rows = [("v",)] * count if "OUTPUT" in sql else []
        else:
            new = self._model.update(sql, params)
            self._rows = [(new,)] if new and "OUTPUT" in sql else []

    async def fetchall(self) -> list[tuple[Any, ...]]:
        rows, self._rows = self._rows, []
        return rows

    async def fetchone(self) -> tuple[Any, ...] | None:
        rows, self._rows = self._rows, []
        return rows[0] if rows else None

    async def close(self) -> None:
        return None


class _MsConn:
    def __init__(self, model: _Model) -> None:
        self._model = model

    async def cursor(self) -> _MsCursor:
        return _MsCursor(self._model)

    async def commit(self) -> None:
        self._model.commits += 1

    async def rollback(self) -> None:
        self._model.rollbacks += 1


class _MsPool:
    def __init__(self, model: _Model) -> None:
        self._model = model

    async def acquire(self) -> _MsConn:
        return _MsConn(self._model)

    async def release(self, _conn: object) -> None:
        return None


def _server_store(backend: str, model: _Model, *, cached: str | None = "v1") -> Any:
    store: Any
    if backend == "postgres":
        store = object.__new__(PostgresStore)
        store._pool = _PgPool(model)
    else:
        store = object.__new__(SqlServerStore)
        store._pool = _MsPool(model)
    store._settings = types.SimpleNamespace(
        command_timeout=0, acquire_timeout=30.0, db_schema="public"
    )
    store._acquire_wait = AcquireWaitHistogram()
    store.committed_txns = 0
    store._reference_cache = {}
    store._reference_versions = {}
    if cached is not None:
        store._reference_cache["orphan"] = {"K": "synthetic"}
        store._reference_versions["orphan"] = cached
    return store


def _lock_entry(backend: str, name: str) -> str:
    if backend == "postgres":
        return f"LOCK {_LOCK_CLASS_REFERENCE}:public:{name}"
    return f"LOCK {_reference_lock(name)}"


async def _purge(store: Any) -> int:
    deleted: int = await store.purge_reference_snapshots(older_than=CUTOFF, declared={"keep"})
    return deleted


BACKENDS = ["postgres", "sqlserver"]


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_set_resynced_after_the_cutoff_is_neither_marked_nor_evicted(
    backend: str,
) -> None:
    """Mutation: drop ``synced_at < ?`` from the UPDATE and the fresh pointer is marked purged."""
    model = _Model()
    store = _server_store(backend, model)

    def resync() -> None:
        model.version, model.synced_at, model.rows = "v2", FRESH, 1
        store._reference_cache["orphan"] = {"K": "fresh"}
        store._reference_versions["orphan"] = "v2"

    model.before_update = resync
    await _purge(store)
    assert model.version == "v2"
    assert store._reference_cache["orphan"] == {"K": "fresh"}
    assert store._reference_versions["orphan"] == "v2"


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_an_aged_zero_row_set_is_marked_and_evicted(backend: str) -> None:
    """An abandoned empty snapshot, or one interrupted between its DELETE and UPDATE."""
    model = _Model(rows=0)
    store = _server_store(backend, model)
    assert await _purge(store) == 0
    assert model.version == "purged:v1"
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_the_count_is_the_rows_the_delete_removed(backend: str) -> None:
    """On SQL Server the fake's rowcount reads -1, so only a count read from OUTPUT gives 3."""
    model = _Model(rows=3)
    store = _server_store(backend, model)
    assert await _purge(store) == 3


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_second_purge_is_a_no_op(backend: str) -> None:
    model = _Model()
    store = _server_store(backend, model)
    assert await _purge(store) == 1
    # A later converge installs the empty purged snapshot; the second pass must not evict it.
    store._reference_cache["orphan"] = {}
    store._reference_versions["orphan"] = "purged:v1"
    assert await _purge(store) == 0
    assert model.version == "purged:v1"
    assert store._reference_versions["orphan"] == "purged:v1"


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_cache_that_moved_to_a_newer_version_is_not_evicted(backend: str) -> None:
    """A write that commits after the purge's UPDATE installs a version the purge never saw."""
    model = _Model()
    store = _server_store(backend, model)

    def newer() -> None:
        store._reference_cache["orphan"] = {"K": "newer"}
        store._reference_versions["orphan"] = "v2"

    model.after_update = newer
    await _purge(store)
    assert store._reference_cache["orphan"] == {"K": "newer"}
    assert store._reference_versions["orphan"] == "v2"


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_cache_already_on_the_purged_pointer_is_evicted(backend: str) -> None:
    """``converge_reference_cache`` may install the purged pointer before the check runs."""
    model = _Model()
    store = _server_store(backend, model)

    def converged() -> None:
        store._reference_versions["orphan"] = "purged:v1"

    model.after_update = converged
    await _purge(store)
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_cache_behind_the_pointer_is_still_evicted(backend: str) -> None:
    """A handle that never converged holds an OLDER version than the one purged. Its rows are the
    purged set's, so keeping them would leave the orphan's values in RAM."""
    model = _Model(version="v2")
    store = _server_store(backend, model, cached="v1")
    await _purge(store)
    assert model.version == "purged:v2"
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_purge_takes_the_set_lock_before_its_delete(backend: str) -> None:
    """Mutation: drop the lock from the purge and the log opens with the DELETE."""
    model = _Model()
    store = _server_store(backend, model)
    await _purge(store)
    log = [e for e in model.log if e != "OPEN"]
    assert log == [_lock_entry(backend, "orphan"), "DELETE", "UPDATE"]


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_sync_takes_the_same_set_lock_before_it_writes(backend: str) -> None:
    """The purge's lock serializes only if the sync takes the same one, before its first write."""
    model = _Model()
    store = _server_store(backend, model)
    store._guard_reference_widths = lambda _name, _rows: None
    store._aencrypt = _identity_encrypt
    await store.write_reference_snapshot(name="orphan", version="v9", rows={"K": "1"})
    writes = [e for e in model.log if e.startswith(("LOCK", "SYNC DELETE", "SYNC WRITE"))]
    assert writes[0] == _lock_entry(backend, "orphan")
    assert writes.count(_lock_entry(backend, "orphan")) == 1
    assert writes[1] == "SYNC DELETE"
    if backend == "postgres":
        assert model.isolation == "read_committed"


async def _identity_encrypt(text: str, *, aad: Any) -> str:
    return text


def test_sqlserver_reference_lock_fits_sp_getapplock() -> None:
    """``sp_getapplock`` takes a resource of at most 255 characters; a set name may be 256."""
    assert len(_reference_lock("n" * 256)) <= 255
    assert _reference_lock("a") != _reference_lock("b")


def test_sqlserver_names_equal_once_padded_share_one_lock() -> None:
    """The ``reference_version`` key compares names padded, so ``codes`` and ``codes `` address
    the same rows and must take the same applock."""
    assert _reference_lock("codes") == _reference_lock("codes  ")


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_a_busy_set_lock_skips_the_set_without_raising(backend: str) -> None:
    """A sync holding the set lock past the timeout skips that set; nothing is marked. SQL Server
    knows the set's transaction rolled back, so its cache stays. A PostgreSQL timeout may also come
    from a COMMIT that landed, so the cached copy of the undeclared set is dropped."""
    model = _Model()
    model.lock_busy = True
    store = _server_store(backend, model)
    assert await _purge(store) == 0
    assert model.version == "v1"
    assert model.rows == 1
    assert model.rollbacks == 1
    if backend == "sqlserver":
        assert store._reference_versions["orphan"] == "v1"
    else:
        assert "orphan" not in store._reference_versions


async def test_sqlserver_a_stored_name_padded_from_a_declared_one_is_kept() -> None:
    """The pointer key compares names padded, so a stored ``orphan `` is the declared ``orphan``."""
    model = _Model()
    store = _server_store("sqlserver", model)
    model.select = lambda: ["orphan "]  # type: ignore[method-assign]
    assert await store.purge_reference_snapshots(older_than=CUTOFF, declared={"orphan"}) == 0
    assert model.version == "v1"
    assert model.rows == 1


@pytest.mark.parametrize("backend", BACKENDS)
async def test_server_rows_left_under_a_purged_pointer_are_deleted_and_evicted(
    backend: str,
) -> None:
    """The UPDATE marks nothing when the pointer is already purged, but the DELETE still removed
    rows the cache may hold, so they are evicted too."""
    model = _Model(version="purged:v1", rows=2)
    store = _server_store(backend, model, cached="v1")
    assert await _purge(store) == 2
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions


async def test_postgres_delete_and_update_share_one_read_committed_transaction() -> None:
    model = _Model()
    store = _server_store("postgres", model)
    await _purge(store)
    assert model.isolation == "read_committed"
    assert model.log[-2:] == ["DELETE", "UPDATE"]
    assert model.commits == 1


async def test_postgres_a_busy_pool_stops_the_purge_without_raising() -> None:
    """The per-set borrow is bounded, so a timeout ends the pass rather than raising out of it.
    The candidate read gets its borrow; the first per-set borrow times out."""
    model = _Model()
    store = _server_store("postgres", model)
    real_acquire = store._pool.acquire
    calls = 0

    async def busy_after_the_read() -> _PgConn:
        nonlocal calls
        calls += 1
        if calls > 1:
            raise StoreAcquireTimeout("synthetic busy pool")
        conn: _PgConn = await real_acquire()
        return conn

    store._pool.acquire = busy_after_the_read
    assert await _purge(store) == 0
    assert model.version == "v1"
    assert store._reference_versions["orphan"] == "v1"


async def _sqlite_version(store: MessageStore) -> str:
    cur = await store._db.execute("SELECT version FROM reference_version WHERE name = 'orphan'")
    row = await cur.fetchone()
    assert row is not None
    return str(row["version"])


async def test_sqlite_an_aged_zero_row_set_is_marked_and_evicted(tmp_path: Path) -> None:
    """BACKLOG #5733 item 1 (S05-87): an abandoned set synced with zero rows is marked."""
    store = await MessageStore.open(tmp_path / "r.db")
    try:
        await _seed(store, "orphan", synced_at=AGED, rows={})
        assert await _purge(store) == 0
        assert await _sqlite_version(store) == "purged:v1"
        assert "orphan" not in store.reference_view()
        assert await _purge(store) == 0
        assert await _sqlite_version(store) == "purged:v1"
    finally:
        await store.close()


async def test_sqlite_the_pointer_update_carries_the_age_predicate(tmp_path: Path) -> None:
    """A predicate test, not a race: SQLite's writer lock keeps a real re-sync out of this window.
    The fresh ``synced_at`` is injected just before the UPDATE so only that statement's own
    predicate can leave the pointer unmarked and the cache in place."""
    store = await MessageStore.open(tmp_path / "r.db")
    try:
        await _seed(store, "orphan", synced_at=AGED, rows={"K": "1"})
        real_execute = store._db.execute
        fired = False

        async def injecting_execute(sql: str, *args: Any) -> Any:
            nonlocal fired
            if not fired and sql.lstrip().startswith("UPDATE reference_version SET row_count"):
                fired = True
                await real_execute(
                    "UPDATE reference_version SET synced_at = ? WHERE name = 'orphan'", (FRESH,)
                )
            return await real_execute(sql, *args)

        store._db.execute = injecting_execute  # type: ignore[method-assign, assignment]
        try:
            await _purge(store)
        finally:
            store._db.execute = real_execute  # type: ignore[method-assign]
        assert fired, "the injection never fired"
        assert await _sqlite_version(store) == "v1"
    finally:
        await store.close()
