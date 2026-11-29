# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""SQL Server attachment races that need no live server: BACKLOG #5695.

* #5695: two releases of overlapping message ids, interleaved so both read before either writes,
  must decref a shared attachment once per join row actually deleted. The fake below models RCSI:
  a plain read sees the committed rows and takes no lock, while a DELETE removes a row once, so the
  second deleter of the same row gets nothing back.
"""

from __future__ import annotations

import asyncio
from typing import Any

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
