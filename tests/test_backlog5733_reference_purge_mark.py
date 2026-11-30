# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5733: the PostgreSQL reference purge must not mark a snapshot synced after the cutoff.

Checked WITHOUT a database server, so it runs everywhere. The fake pool runs the purge's real SQL
against an in-memory SQLite copy of the two tables, so the statements' own predicates decide what is
deleted and marked. A sync that commits between the purge's DELETE and its pointer mark leaves a fresh
pointer over live rows. Before the fix the mark had no age check and set that pointer to ``purged:``,
which hides the live rows from every follower's converge.

The live twin, with real lock waits, is in ``tests/test_postgres_store.py``.
"""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from typing import Any

from messagefoundry.store.postgres import PostgresStore

_CUTOFF = 1_000.0
_OLD = 10.0
_FRESH = 5_000.0


class _SqlitePool:
    """Stands in for the asyncpg pool. Each call runs alone and commits, as the purge's own
    autocommit statements do. ``before_mark`` runs just before the pointer mark, to model a sync that
    commits between the DELETE and the mark."""

    def __init__(self) -> None:
        self.db = sqlite3.connect(":memory:")
        self.db.executescript(
            "CREATE TABLE reference_version (name TEXT PRIMARY KEY, version TEXT, synced_at REAL,"
            " row_count INTEGER);"
            "CREATE TABLE reference (name TEXT, version TEXT, key TEXT, value TEXT);"
        )
        self.before_mark: Callable[[], None] | None = None
        self.marks: list[str] = []

    def sync(self, name: str, version: str, synced_at: float, rows: dict[str, str]) -> None:
        """What ``write_reference_snapshot`` commits: every old row out, the new rows and pointer in."""
        self.db.execute("DELETE FROM reference WHERE name = ?", (name,))
        self.db.executemany(
            "INSERT INTO reference VALUES (?, ?, ?, ?)",
            [(name, version, k, v) for k, v in rows.items()],
        )
        self.db.execute(
            "INSERT INTO reference_version VALUES (?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET"
            " version = excluded.version, synced_at = excluded.synced_at,"
            " row_count = excluded.row_count",
            (name, version, synced_at, len(rows)),
        )
        self.db.commit()

    @staticmethod
    def _sql(sql: str) -> str:
        return re.sub(r"\$(\d+)", r"?\1", sql)

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        cur = self.db.execute(self._sql(sql), args)
        cols = [d[0] for d in cur.description]
        return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]

    async def execute(self, sql: str, *args: Any) -> str:
        if sql.startswith("UPDATE reference_version"):
            self.marks.append(sql)
            if self.before_mark is not None:
                self.before_mark()
        cur = self.db.execute(self._sql(sql), args)
        self.db.commit()
        return f"{sql.split()[0]} {cur.rowcount}"

    def pointer(self, name: str) -> tuple[str, int]:
        row = self.db.execute(
            "SELECT version, row_count FROM reference_version WHERE name = ?", (name,)
        ).fetchone()
        assert row is not None
        return row[0], row[1]

    def rows(self, name: str) -> list[tuple[str, str]]:
        return self.db.execute(
            "SELECT version, key FROM reference WHERE name = ? ORDER BY key", (name,)
        ).fetchall()


def _store(pool: _SqlitePool) -> PostgresStore:
    store = object.__new__(PostgresStore)
    store._pool = pool
    store._reference_cache = {"orphan": {"k1": "old"}}
    store._reference_versions = {"orphan": "v1"}
    return store


async def _purge(store: PostgresStore) -> int:
    return await store.purge_reference_snapshots(older_than=_CUTOFF, declared={"declared"})


async def test_a_sync_between_the_delete_and_the_mark_is_not_marked() -> None:
    pool = _SqlitePool()
    pool.sync("orphan", "v1", _OLD, {"k1": "old", "k2": "old"})
    pool.before_mark = lambda: pool.sync("orphan", "v2", _FRESH, {"k1": "new"})
    store = _store(pool)

    assert await _purge(store) == 2

    # The sync's pointer and rows are live. Before #5733 the mark set this to ("purged:v2", 0), so a
    # follower's converge would load an empty set over rows the store still holds.
    assert pool.pointer("orphan") == ("v2", 1)
    assert pool.rows("orphan") == [("v2", "k1")]
    # Eviction is unchanged: this process drops its copy, as before. In a cluster a converge reloads
    # the live rows; on a single node nothing does until the set's next sync, also as before.
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions


async def test_an_old_pointer_is_still_marked_and_evicted() -> None:
    pool = _SqlitePool()
    pool.sync("orphan", "v1", _OLD, {"k1": "old", "k2": "old"})
    store = _store(pool)

    assert await _purge(store) == 2

    assert pool.pointer("orphan") == ("purged:v1", 0)
    assert pool.rows("orphan") == []
    assert "orphan" not in store._reference_cache
    assert "orphan" not in store._reference_versions
    # A second pass finds nothing to delete and changes nothing.
    assert await _purge(store) == 0
    assert pool.pointer("orphan") == ("purged:v1", 0)


async def test_a_resync_that_looks_old_is_still_marked() -> None:
    """A sync whose own clock puts its synced_at before the cutoff is marked, as before #5733."""
    pool = _SqlitePool()
    pool.sync("orphan", "v1", _OLD, {"k1": "old"})
    pool.before_mark = lambda: pool.sync("orphan", "v2", _OLD + 1, {"k1": "new"})
    store = _store(pool)

    await _purge(store)

    assert pool.pointer("orphan") == ("purged:v2", 0)


async def test_the_mark_keeps_its_where_clause() -> None:
    """The age check must stay out of the WHERE. There PostgreSQL would test it against the
    statement's snapshot, skip the row without waiting for a sync's pointer write, and leave a
    pointer unmarked that the pre-#5733 statement waited for and marked. The live test in
    tests/test_postgres_store.py measures that wait."""
    pool = _SqlitePool()
    pool.sync("orphan", "v1", _OLD, {"k1": "old"})
    await _purge(_store(pool))

    assert len(pool.marks) == 1
    where = pool.marks[0].split(" WHERE ", 1)[1]
    assert where == "name = $1 AND version NOT LIKE 'purged:%'"
