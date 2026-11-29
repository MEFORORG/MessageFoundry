# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The parity body read opens a dead row's payload before its last_error cell, and on SQL Server
ends the read transaction it opened (BACKLOG #5736).

SQLite runs for real. Postgres and SQL Server ``outbox_payloads_for`` run on a stub object,
because the server backends need a live database here; the stub supplies only the attributes
each method reads. Synthetic data only.
"""

from __future__ import annotations

import pathlib
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.store import MessageStore, OutboxStatus
from messagefoundry.store.crypto import AesGcmCipher, CipherError, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import QueueTagError
from messagefoundry.store.sqlserver import SqlServerStore
from tests.test_claim_transient_open import _side

_DEST = "OB_B20027"


async def _open(tmp_path: pathlib.Path) -> tuple[MessageStore, pathlib.Path]:
    cipher = make_cipher(generate_key(), write_v2=True)
    assert isinstance(cipher, AesGcmCipher)
    db = tmp_path / "b20027.db"
    store = await MessageStore.open(db, cipher=cipher)
    for i in range(2):
        await store.enqueue_message(channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{i}")])
    return store, db


async def test_sqlite_payloads_for_leaves_out_a_dead_tag_failed_row_before_its_last_error(
    tmp_path: pathlib.Path,
) -> None:
    store, db = await _open(tmp_path)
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
