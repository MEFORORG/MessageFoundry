# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The unordered claim releases its batch when opening it raises, keeps its own order, and
refuses a negative limit (BACKLOG #5723). The parity body read opens a dead row's payload before
its last_error cell, and on SQL Server ends the read transaction it opened (BACKLOG #5736).

SQLite runs for real. Postgres ``claim_ready`` and SQL Server ``outbox_payloads_for`` run on a
stub object, because the server backends need a live database here; the stub supplies only the
attributes each method reads. Synthetic data only.
"""

from __future__ import annotations

import pathlib
import sqlite3
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.store import MessageStore, OutboxStatus
from messagefoundry.store.crypto import AesGcmCipher, CipherError, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import QueueTagError, queue_open_fault
from messagefoundry.store.sqlserver import SqlServerStore
from tests.test_claim_transient_open import _OutageCipher, _side

_DEST = "OB_B20027"


async def _open(tmp_path: pathlib.Path, n: int) -> tuple[MessageStore, _OutageCipher, pathlib.Path]:
    inner = make_cipher(generate_key(), write_v2=True)
    assert isinstance(inner, AesGcmCipher)
    cipher = _OutageCipher(inner)
    db = tmp_path / "b20027.db"
    store = await MessageStore.open(db, cipher=cipher)  # type: ignore[arg-type]
    for i in range(n):
        await store.enqueue_message(channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{i}")])
    return store, cipher, db


async def test_sqlite_claim_ready_releases_the_batch_when_the_set_aside_fails(
    tmp_path: pathlib.Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    store, cipher, db = await _open(tmp_path, 3)
    try:
        cipher.healthy_opens = 1  # the first row opens; the second does not
        cipher.fault = lambda: CipherError("bad cell")

        async def _disk_error(*_a: Any, **_k: Any) -> None:
            raise sqlite3.OperationalError("disk I/O error")

        monkeypatch.setattr(store, "dead_letter_now", _disk_error)
        monkeypatch.setattr(store, "_set_aside_claimed", _disk_error)
        claimed_at = time.time() + 1.0
        with pytest.raises(sqlite3.OperationalError):
            await store.claim_ready(10, now=claimed_at, destination_name=_DEST)
        rows = _side(
            db,
            "SELECT status, attempts, next_attempt_at FROM queue WHERE destination_name=?",
            (_DEST,),
        )
        # The opened row, the failing row and the unread row all go back to pending, with the
        # claim's attempt undone and a backoff past the claim, so none is re-claimed at once.
        assert [(str(s), int(a)) for s, a, _n in rows] == [(OutboxStatus.PENDING.value, 0)] * 3
        assert all(float(n) > claimed_at for _s, _a, n in rows), rows
    finally:
        await store.close()


async def test_sqlite_claim_ready_returns_items_in_next_attempt_order(
    tmp_path: pathlib.Path,
) -> None:
    store, _cipher, db = await _open(tmp_path, 3)
    try:
        ids = [
            str(r[0])
            for r in _side(
                db, "SELECT id FROM queue WHERE destination_name=? ORDER BY id", (_DEST,)
            )
        ]
        # Due order is the reverse of id order, so a re-select in id order is caught.
        for rank, row_id in enumerate(reversed(ids)):
            _side(db, "UPDATE queue SET next_attempt_at=? WHERE id=?", (1.0 + rank, row_id))
        items = await store.claim_ready(10, now=100.0, destination_name=_DEST)
        assert [i.id for i in items] == list(reversed(ids))
    finally:
        await store.close()


async def test_sqlite_claim_ready_refuses_a_negative_limit(tmp_path: pathlib.Path) -> None:
    store, _cipher, db = await _open(tmp_path, 2)
    try:
        with pytest.raises(ValueError, match="negative"):
            await store.claim_ready(-1, destination_name=_DEST)
        statuses = {str(r[0]) for r in _side(db, "SELECT status FROM queue")}
        assert statuses == {OutboxStatus.PENDING.value}
    finally:
        await store.close()


async def test_sqlite_payloads_for_leaves_out_a_dead_tag_failed_row_before_its_last_error(
    tmp_path: pathlib.Path,
) -> None:
    store, _cipher, db = await _open(tmp_path, 2)
    try:
        rows = _side(db, "SELECT id, message_id FROM queue WHERE destination_name=?", (_DEST,))
        (a_id, a_msg), (b_id, _b_msg) = rows
        await store.dead_letter_now(str(a_id), "first failure")
        await store.dead_letter_now(str(b_id), "second failure")
        # Row A's last_error becomes row B's cell, which does not open under A's id, and its
        # destination changes, so its payload fails its queue tag.
        (b_err,) = _side(db, "SELECT last_error FROM queue WHERE id=?", (b_id,))[0]
        _side(
            db,
            "UPDATE queue SET last_error=?, destination_name=? WHERE id=?",
            (b_err, "OB_MOVED", a_id),
        )
        assert await store.outbox_payloads_for(str(a_msg)) == []
    finally:
        await store.close()


# --- Postgres claim_ready, on a stub ------------------------------------------------------------


def _pg_stub(rows: list[dict[str, Any]], *, set_aside_fails: bool) -> SimpleNamespace:
    calls: list[list[str]] = []

    async def _fetchall(_sql: str, *_args: Any) -> list[dict[str, Any]]:
        return rows

    def _outbox_item(row: dict[str, Any]) -> Any:
        if row["bad"]:
            raise CipherError("bad cell")
        return SimpleNamespace(id=row["id"])

    async def _dead_letter_unopenable(_row: Any, exc: CipherError) -> Any:
        return queue_open_fault(exc)

    async def _set_aside_claimed(_tail: Any, _now: Any) -> None:
        if set_aside_fails:
            raise OSError("connection reset")

    class _PgConn:
        @asynccontextmanager
        async def _txn(self) -> AsyncIterator[None]:
            yield

        def transaction(self) -> Any:
            return self._txn()

        async def execute(self, sql: str, *args: Any) -> None:
            # The release names this node's owner, so a reclaimed row is not re-pended.
            assert "owner=$6" in sql and args[5] == "node-a"
            calls.append(list(args[3]))

    @asynccontextmanager
    async def _timed_acquire() -> AsyncIterator[_PgConn]:
        yield _PgConn()

    return SimpleNamespace(
        _settings=SimpleNamespace(lease_ttl_seconds=30.0),
        _owner="node-a",
        _leader_epoch=None,
        _lease_key=None,
        _cipher=None,
        _fetchall=_fetchall,
        _outbox_item=_outbox_item,
        _dead_letter_unopenable=_dead_letter_unopenable,
        _set_aside_claimed=_set_aside_claimed,
        _timed_acquire=_timed_acquire,
        calls=calls,
    )


async def test_postgres_claim_ready_releases_the_batch_when_the_set_aside_fails() -> None:
    rows = [
        {"id": "r1", "seq": 1, "next_attempt_at": 1.0, "bad": False},
        {"id": "r2", "seq": 2, "next_attempt_at": 2.0, "bad": True},
        {"id": "r3", "seq": 3, "next_attempt_at": 3.0, "bad": False},
    ]
    stub = _pg_stub(rows, set_aside_fails=True)
    with pytest.raises(OSError):
        await PostgresStore.claim_ready(stub, 10, now=10.0)  # type: ignore[arg-type]
    assert stub.calls == [["r1", "r2", "r3"]]


async def test_postgres_claim_ready_returns_items_in_next_attempt_order() -> None:
    rows = [
        {"id": "late", "seq": 4, "next_attempt_at": 3.0, "bad": False},
        {"id": "early", "seq": 5, "next_attempt_at": 1.0, "bad": False},
        {"id": "mid", "seq": 6, "next_attempt_at": 2.0, "bad": False},
    ]
    stub = _pg_stub(rows, set_aside_fails=False)
    items = await PostgresStore.claim_ready(stub, 10, now=10.0)  # type: ignore[arg-type]
    assert [i.id for i in items] == ["early", "mid", "late"]
    assert stub.calls == []


# --- SQL Server outbox_payloads_for, on a stub --------------------------------------------------


class _Conn:
    def __init__(self) -> None:
        self.ended: list[str] = []


def _ms_stub(rows: list[dict[str, Any]], *, tag_fails: bool) -> tuple[SimpleNamespace, _Conn]:
    conn = _Conn()

    async def _fetchall(_sql: str, _params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return rows

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[_Conn]:
        yield conn

    @asynccontextmanager
    async def _cursor(_conn: Any) -> AsyncIterator[object]:
        yield object()

    async def _open_queue_body(_cur: Any, row: dict[str, Any], *, alert: bool) -> str:
        if tag_fails:
            raise QueueTagError("tag failed")
        return "BODY"

    async def _adec(value: Any, *, aad: bytes) -> Any:
        return value

    async def _commit_read(c: _Conn) -> None:
        c.ended.append("commit")

    async def _rollback_or_discard(c: _Conn, *, within: float | None = None) -> None:
        c.ended.append("rollback")

    stub = SimpleNamespace(
        _fetchall=_fetchall,
        _acquire=_acquire,
        _cursor=_cursor,
        _open_queue_body=_open_queue_body,
        _adec=_adec,
        _commit_read=_commit_read,
        _rollback_or_discard=_rollback_or_discard,
    )
    return stub, conn


def _ms_row(status: str) -> dict[str, Any]:
    return {"id": "q1", "status": status, "payload": "sealed", "body_ref": None, "last_error": None}


async def test_sqlserver_payloads_for_commits_its_read() -> None:
    stub, conn = _ms_stub([_ms_row(OutboxStatus.PENDING.value)], tag_fails=False)
    out = await SqlServerStore.outbox_payloads_for(stub, "m1")  # type: ignore[arg-type]
    assert [r["payload"] for r in out] == ["BODY"]
    assert conn.ended == ["commit"]


async def test_sqlserver_payloads_for_rolls_back_a_refused_read() -> None:
    stub, conn = _ms_stub([_ms_row(OutboxStatus.PENDING.value)], tag_fails=True)
    with pytest.raises(QueueTagError):
        await SqlServerStore.outbox_payloads_for(stub, "m1")  # type: ignore[arg-type]
    assert conn.ended == ["rollback"]


async def test_postgres_payloads_for_leaves_out_a_dead_tag_failed_row_before_its_last_error() -> (
    None
):
    decoded: list[str] = []

    async def _fetchall(_sql: str, *_args: Any) -> list[dict[str, Any]]:
        return [
            {"id": "q1", "status": OutboxStatus.DEAD.value, "payload": "sealed", "body_ref": None}
        ]

    async def _open_queue_body(_conn: Any, _row: Any, *, alert: bool) -> str:
        raise QueueTagError("tag failed")

    def _decode_record(row: dict[str, Any], *_a: Any) -> dict[str, Any]:
        decoded.append(row["id"])
        raise CipherError("last_error does not open")

    stub = SimpleNamespace(
        _fetchall=_fetchall,
        _cipher=None,
        _open_queue_body=_open_queue_body,
        _decode_record=_decode_record,
    )
    assert await PostgresStore.outbox_payloads_for(stub, "m1") == []  # type: ignore[arg-type]
    assert decoded == []


async def test_sqlserver_claim_ready_releases_the_batch_when_the_set_aside_fails() -> None:
    columns = ["id", "message_id", "channel_id", "destination_name", "handler_name"]
    columns += ["payload", "attempts"]
    rows = [(f"r{i}", "m", "IB", _DEST, None, "sealed", 1) for i in (1, 2, 3)]
    released: list[list[str]] = []

    class _Cur:
        description = [(c,) for c in columns]

        async def execute(self, *_a: Any) -> None:
            return None

        async def fetchall(self) -> list[tuple[Any, ...]]:
            return rows

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[object]:
        yield object()

    @asynccontextmanager
    async def _cursor(_conn: Any) -> AsyncIterator[_Cur]:
        yield _Cur()

    async def _commit(_conn: Any) -> None:
        return None

    def _open_claimed(d: dict[str, Any], _stage: str) -> str:
        if d["id"] == "r2":
            raise CipherError("bad cell")
        return "BODY"

    async def _dead_letter_unopenable(_d: Any, _stage: str, exc: CipherError) -> Any:
        return queue_open_fault(exc)

    async def _set_aside_claimed(_tail: Any, _now: Any) -> None:
        raise OSError("connection reset")

    async def reschedule_claimed(ids: list[str], _at: float, _now: float | None = None) -> None:
        released.append(list(ids))

    stub = SimpleNamespace(
        _leader_epoch=None,
        _cipher=None,
        _acquire=_acquire,
        _cursor=_cursor,
        _commit=_commit,
        _open_claimed=_open_claimed,
        _dead_letter_unopenable=_dead_letter_unopenable,
        _set_aside_claimed=_set_aside_claimed,
        reschedule_claimed=reschedule_claimed,
    )
    with pytest.raises(OSError):
        await SqlServerStore.claim_ready(stub, 10, now=10.0)  # type: ignore[arg-type]
    assert released == [["r1", "r2", "r3"]]


@pytest.mark.parametrize("cls", [PostgresStore, SqlServerStore], ids=["postgres", "sqlserver"])
async def test_server_claim_ready_refuses_a_negative_limit(cls: type[Any]) -> None:
    with pytest.raises(ValueError, match="negative"):
        await cls.claim_ready(SimpleNamespace(), -1)
