# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""SQL Server attachment races that need no live server: BACKLOG #5695, #5696.

* #5695: two releases of overlapping message ids, interleaved so both read before either writes,
  must decref a shared attachment once per join row actually deleted. The fake below models RCSI:
  a plain read sees the committed rows and takes no lock, while a DELETE removes a row once, so the
  second deleter of the same row gets nothing back.
* #5696: the startup sweep reads what it deleted from OUTPUT, which a session-wide
  ``SET NOCOUNT ON`` cannot hide, and probes each group's header with a locking read. The fake
  models the two reads RCSI gives; no test here or on a live leg runs the put race on a server.
  The sweep also commits each reclaim on its own, which the tests here check by statement order.
  The sweep tests in ``tests/test_sqlserver_store.py`` run only on the gated SQL Server legs and
  cover the counts and, as RANGELOCK-5696, how long a sibling session waits on a probe's lock.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import pytest

from messagefoundry.store.sqlserver import SqlServerStore

_REF = "a" * 64


class _Db:
    """The rows two releases share: ``message_attachment`` links, headers, chunk counts."""

    def __init__(self, links: list[tuple[str, str]], refcount: dict[str, int]) -> None:
        self.links = list(links)
        self.refcount = dict(refcount)
        self.chunks = dict.fromkeys(refcount, 3)


class _RaceCursor:
    """One transaction's cursor. Its first statement waits at ``barrier`` after it runs, so two
    releases both run their first statement before either runs a second one."""

    def __init__(self, db: _Db, barrier: asyncio.Barrier) -> None:
        self._db = db
        self._barrier = barrier
        self._first = True
        self._rows: list[tuple[Any, ...]] = []
        self.description: list[tuple[str]] = []

    @staticmethod
    def _ids(params: tuple[object, ...]) -> set[str]:
        return {str(p) for p in params}

    async def execute(self, sql: str, params: tuple[object, ...] = ()) -> None:
        self._rows = []
        if sql.startswith("SELECT attachment_id, COUNT(*)"):
            counts: dict[str, int] = {}
            for msg, ref in self._db.links:
                if msg in self._ids(params):
                    counts[ref] = counts.get(ref, 0) + 1
            self.description = [("attachment_id",), ("n",)]
            self._rows = sorted(counts.items())
        elif sql.startswith("DELETE FROM message_attachment"):
            ids = self._ids(params)
            gone = [link for link in self._db.links if link[0] in ids]
            self._db.links = [link for link in self._db.links if link[0] not in ids]
            if "OUTPUT deleted.attachment_id" in sql:
                self._rows = [(ref,) for _, ref in gone]
        elif sql.startswith("UPDATE attachment SET refcount = CASE"):
            count, target = params[0], str(params[2])
            assert isinstance(count, int)
            if target in self._db.refcount:
                self._db.refcount[target] = max(0, self._db.refcount[target] - count)
        elif sql.startswith("DELETE FROM attachment_chunk"):
            ref = str(params[0])
            if self._db.refcount.get(ref, 1) <= 0:
                self._db.chunks.pop(ref, None)
        elif sql.startswith("DELETE FROM attachment WHERE"):
            ref = str(params[0])
            if self._db.refcount.get(ref, 1) <= 0:
                del self._db.refcount[ref]
        else:
            raise AssertionError(f"unexpected statement: {sql}")
        if self._first:
            self._first = False
            await self._barrier.wait()

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


async def test_overlapping_releases_decref_a_shared_attachment_once_per_link() -> None:
    """Red before #5740 (BACKLOG #5695): each release tallied the join rows with a plain read, so
    both counted the link they share and the attachment a third message still holds was
    collected. The release now decrefs exactly the rows its own DELETE removed."""
    # m1, m2 and m3 each hold the attachment once. One release covers m1 and m2, the other m2.
    db = _Db([("m1", _REF), ("m2", _REF), ("m3", _REF)], {_REF: 3})
    barrier = asyncio.Barrier(2)
    store = SqlServerStore.__new__(SqlServerStore)
    await asyncio.gather(
        store._release_message_attachments(
            _RaceCursor(db, barrier), "message_id IN (?,?)", ("m1", "m2")
        ),
        store._release_message_attachments(_RaceCursor(db, barrier), "message_id IN (?)", ("m2",)),
    )
    assert db.links == [("m3", _REF)]
    # m3 still holds it: one reference left, and its header and chunks are still stored.
    assert db.refcount == {_REF: 1}
    assert db.chunks == {_REF: 3}


async def test_a_lone_release_still_collects_its_last_reference() -> None:
    """The control: with no sibling holder, the release drives the refcount to 0 and collects it."""
    db = _Db([("m1", _REF)], {_REF: 1})
    barrier = asyncio.Barrier(1)
    store = SqlServerStore.__new__(SqlServerStore)
    await store._release_message_attachments(_RaceCursor(db, barrier), "message_id IN (?)", ("m1",))
    assert db.links == []
    assert db.refcount == {}
    assert db.chunks == {}


# --- #5696: the startup sweep ------------------------------------------------------------------


class _SweepCursor:
    """Reports ``rowcount == -1`` always, as a session-wide ``SET NOCOUNT ON`` does. A store
    holds the refcount-0 headers ``zero``, the header-less chunk groups ``orphans``, and
    ``racing``: a put that commits its header and chunks while the sweep runs. Under RCSI a plain
    read cannot see that header, while a DELETE's scan and a locking read see the chunks and the
    header. Each statement is answered by what it would read or delete."""

    rowcount = -1

    def __init__(self, zero: list[str], orphans: list[str], racing: tuple[str, ...] = ()) -> None:
        self.headers = set(zero)
        self._zero = set(zero)
        self._racing = set(racing)
        self.chunks = dict.fromkeys([*zero, *orphans, *racing], 2)
        self._current: list[tuple[Any, ...]] = []
        self.executed: list[str] = []

    def _plain_headerless(self) -> list[str]:
        return sorted(r for r in self.chunks if r not in self.headers)

    async def execute(self, sql: str, *params: Any) -> None:
        self.executed.append(sql)
        self._current = []
        if sql.startswith("SELECT COUNT(DISTINCT attachment_id)"):
            self._current = [(len(self._plain_headerless()),)]
        elif sql.startswith("SELECT DISTINCT attachment_id FROM attachment_chunk"):
            self._current = [(ref,) for ref in self._plain_headerless()]
        elif sql.startswith("SELECT id FROM attachment WHERE refcount<=0"):
            self._current = [(ref,) for ref in sorted(self.headers & self._zero)]
        elif sql.startswith("DELETE FROM attachment "):
            ref = params[0][0]
            if ref in self.headers & self._zero:
                self.headers.discard(ref)
                if "OUTPUT deleted.id" in sql:
                    self._current = [(ref,)]
        elif sql.startswith("DELETE FROM attachment_chunk"):
            if "WITH (HOLDLOCK)" in sql:
                ((ref, _),) = params
                locked = self.headers | self._racing
                targets = [] if ref in locked else [ref]
            else:
                targets = [params[0][0]]
            deleted = [(ref,) for ref in targets for _ in range(self.chunks.pop(ref, 0))]
            if "OUTPUT deleted.attachment_id" in sql:
                self._current = deleted
        else:
            raise AssertionError(f"unexpected statement: {sql}")

    async def fetchall(self) -> list[tuple[Any, ...]]:
        rows, self._current = self._current, []
        return rows

    async def fetchone(self) -> tuple[Any, ...] | None:
        return self._current.pop(0) if self._current else None


class _SweepConn:
    async def rollback(self) -> None:
        raise AssertionError("the sweep must not roll back here")


def _sweeper(cur: _SweepCursor) -> tuple[SqlServerStore, list[int]]:
    """``commits`` records 1 for a counted write commit and 0 for a read commit, in order; each
    is also logged into ``cur.executed`` so a test can see where it fell between statements."""
    store = SqlServerStore.__new__(SqlServerStore)
    commits: list[int] = []

    @asynccontextmanager
    async def _acquire(*args: Any, **kwargs: Any) -> AsyncIterator[_SweepConn]:
        yield _SweepConn()

    @asynccontextmanager
    async def _cursor(conn: Any) -> AsyncIterator[_SweepCursor]:
        yield cur

    async def _commit(conn: Any) -> None:
        commits.append(1)
        cur.executed.append("<commit>")

    async def _commit_read(conn: Any) -> None:
        commits.append(0)
        cur.executed.append("<commit-read>")

    store._acquire = _acquire  # type: ignore[method-assign]
    store._cursor = _cursor  # type: ignore[method-assign]
    store._commit = _commit  # type: ignore[method-assign]
    store._commit_read = _commit_read  # type: ignore[method-assign]
    return store, commits


async def test_the_sweep_counts_what_it_deleted_under_nocount() -> None:
    """Red before BACKLOG #5696 (S05-46): ``rowcount`` of -1 was clamped to 0, so a sweep that
    reclaimed attachments reported none. The counts now come from OUTPUT."""
    zero, orphan = "b" * 64, "c" * 64
    cur = _SweepCursor(zero=[zero], orphans=[orphan])
    store, commits = _sweeper(cur)
    assert await store.sweep_orphan_attachments() == 2
    # Read commits close each candidate read; one write commit per attachment reclaimed.
    assert commits == [0, 1, 0, 1]


async def test_the_sweep_reports_nothing_when_nothing_went() -> None:
    """The control: an empty store reclaims nothing and counts no write commit."""
    store, commits = _sweeper(_SweepCursor(zero=[], orphans=[]))
    assert await store.sweep_orphan_attachments() == 0
    assert commits == [0, 0]


async def test_the_sweep_commits_each_reclaim_before_the_next_one() -> None:
    """Red before this fix (BACKLOG #5696, the hold on PR 3461): the sweep committed once at its
    end, so every probe's key-range lock and every deleted header's lock was held for the whole
    sweep, and a sibling engine shard's put into a probed gap or incref of the next header waited
    that long. Now each refcount-0 attachment (header and chunks together) and each header-less
    group commits before the next statement that takes a lock; the live measurement is in
    ``tests/test_sqlserver_store.py`` (RANGELOCK-5696)."""
    zero = ["b" * 64, "b" * 63 + "c"]
    cur = _SweepCursor(zero=zero, orphans=["c" * 64, "d" * 64], racing=("e" * 64,))
    store, _ = _sweeper(cur)
    assert await store.sweep_orphan_attachments() == 4
    seq = [sql for sql in cur.executed if sql.startswith(("DELETE", "<commit"))]
    assert seq.pop(0) == "<commit-read>"  # the refcount-0 candidate read, released at once
    assert seq[0].startswith("DELETE FROM attachment OUTPUT deleted.id WHERE id=?")
    # Each refcount-0 attachment: its header DELETE, its chunk DELETE, then a commit.
    chunk_delete = "DELETE FROM attachment_chunk WHERE attachment_id=?"
    assert seq[:6] == [seq[0], chunk_delete, "<commit>", seq[0], chunk_delete, "<commit>"]
    probes = [i for i, sql in enumerate(seq) if "WITH (HOLDLOCK)" in sql]
    assert len(probes) == 3  # c, d, and the racing put's group, which it keeps
    for at in probes:
        assert seq[at - 1].startswith("<commit"), seq
        assert seq[at + 1].startswith("<commit"), seq
    assert cur.chunks == {"e" * 64: 2}


async def test_the_sweep_keeps_an_attachment_increffed_after_its_candidate_read() -> None:
    """BACKLOG #5696: the refcount-0 candidates come from a plain read, so an incref can commit
    before the attachment's own DELETE. That DELETE re-checks refcount, finds the header live,
    and the sweep keeps header and chunks, with a read commit rather than a counted one."""
    live, zero = "b" * 64, "c" * 64

    class _IncreffedCursor(_SweepCursor):
        async def execute(self, sql: str, *params: Any) -> None:
            if sql.startswith("DELETE FROM attachment OUTPUT deleted.id"):
                assert "AND refcount<=0" in sql
                if params[0][0] == live:
                    self.executed.append(sql)
                    self._current = []  # the latest committed row has refcount 1
                    return
            await super().execute(sql, *params)

    cur = _IncreffedCursor(zero=[live, zero], orphans=[])
    store, commits = _sweeper(cur)
    assert await store.sweep_orphan_attachments() == 1
    assert live in cur.headers
    assert cur.chunks == {live: 2}
    assert commits == [0, 0, 1, 0]  # candidate read, the kept one, the reclaimed one, groups read


async def test_the_sweep_keeps_the_chunks_of_a_put_committing_under_it() -> None:
    """Red before BACKLOG #5696: under RCSI the header probe read a statement snapshot while the
    DELETE's scan read the latest committed chunks, so a put committing during the statement lost
    its chunks under a surviving header. The fake models those two reads; on a live server the
    race is not reproducible on demand."""
    zero, orphan, racing = "b" * 64, "c" * 64, "d" * 64
    cur = _SweepCursor(zero=[zero], orphans=[orphan], racing=(racing,))
    store, _ = _sweeper(cur)
    assert await store.sweep_orphan_attachments() == 2
    assert cur.chunks == {racing: 2}


async def test_the_sweep_probes_one_header_at_a_time_with_a_locking_read() -> None:
    """Each header-less group is deleted under a locking probe of its own header key, so the
    sweep does not lock every header in the table."""
    zero, orphan = "b" * 64, "c" * 64
    cur = _SweepCursor(zero=[zero], orphans=[orphan])
    store, _ = _sweeper(cur)
    await store.sweep_orphan_attachments(older_than=1.0)
    deletes = [sql for sql in cur.executed if sql.startswith("DELETE")]
    assert [sql.split(" ")[2] for sql in deletes] == [
        "attachment",
        "attachment_chunk",
        "attachment_chunk",
    ]
    # The refcount-0 attachment's chunks go by its own id, under its held header key; only the
    # header-less group is probed.
    assert deletes[1] == "DELETE FROM attachment_chunk WHERE attachment_id=?"
    assert "FROM attachment WITH (HOLDLOCK) WHERE id=?)" in deletes[2]


async def test_a_failed_sweep_rolls_back_through_the_discarding_rollback_after_the_cursor() -> None:
    """Red before this fix (BACKLOG #5696): a failed sweep called a bare ``conn.rollback()`` inside
    the cursor while the probes' HOLDLOCK locks were held, so a rollback that failed too recycled a
    connection whose transaction may still be open. It now uses ``_rollback_or_discard`` after the
    cursor closes, as ``put_attachment`` does."""

    class _Deadlocked(Exception):
        pass

    class _FailingCursor(_SweepCursor):
        async def execute(self, sql: str, *params: Any) -> None:
            if "WITH (HOLDLOCK)" in sql:
                raise _Deadlocked("chosen as the deadlock victim")
            await super().execute(sql, *params)

    cur = _FailingCursor(zero=["b" * 64], orphans=["c" * 64])
    store, commits = _sweeper(cur)
    events: list[str] = []

    @asynccontextmanager
    async def _cursor(conn: Any) -> AsyncIterator[_SweepCursor]:
        try:
            yield cur
        finally:
            events.append("cursor closed")

    async def _rollback_or_discard(conn: Any, *, within: float | None = None) -> None:
        events.append("rollback_or_discard")

    store._cursor = _cursor  # type: ignore[method-assign]
    store._rollback_or_discard = _rollback_or_discard  # type: ignore[method-assign]
    with pytest.raises(_Deadlocked):
        await store.sweep_orphan_attachments()
    assert events == ["cursor closed", "rollback_or_discard"]
    # The refcount-0 attachment, header and chunks, committed before the probe failed and is kept
    # whole; only the failed group's transaction is rolled back.
    assert commits == [0, 1, 0]
