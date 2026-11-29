# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""When a live row's last_error fails to open in ``outbox_payloads_for``, the raised error's
traceback holds no body the read already opened (BACKLOG #5736, the #5884 traceback-retention
class). SQLite runs for real; the server twins run on a stub. Synthetic data only."""

from __future__ import annotations

import pathlib
import sqlite3
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from types import SimpleNamespace, TracebackType
from typing import Any

from messagefoundry.config.models import RetryPolicy
from messagefoundry.store import MessageStore, OutboxStatus
from messagefoundry.store.crypto import CipherError, generate_key, make_cipher
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore

BODY = "MSH|^~\\&|S|F|R|RF|20260101||ADT^A01|SYNTH-BODY-B20027|P|2.5.1\r"


def _frames_hold(tb: TracebackType | None, text: str) -> list[str]:
    """The names of the locals, in every frame below the test's own, whose repr holds ``text``."""
    held: list[str] = []
    tb = tb.tb_next if tb is not None else None  # skip the test frame
    while tb is not None:
        for name, value in tb.tb_frame.f_locals.items():
            if text in repr(value):
                held.append(f"{tb.tb_frame.f_code.co_name}.{name}")
        tb = tb.tb_next
    return held


async def _raise_from(call: Any) -> BaseException:
    try:
        await call
    except CipherError as exc:
        return exc
    raise AssertionError("the read did not raise")


async def test_sqlite_payloads_for_drops_opened_bodies_before_raising(
    tmp_path: pathlib.Path,
) -> None:
    db = tmp_path / "tb.db"
    store = await MessageStore.open(db, cipher=make_cipher(generate_key(), write_v2=True))
    try:
        mid = await store.enqueue_message(
            channel_id="IB", raw=BODY, deliveries=[("OB_A", BODY), ("OB_B", BODY)], now=10.0
        )
        for d in await store.outbox_for(mid):
            await store.mark_failed(d["id"], "refused", RetryPolicy(max_attempts=None), now=10.0)
        side = sqlite3.connect(db, timeout=30)
        try:
            # OB_B (read second) gets OB_A's last_error cell, which does not open under its id.
            (a_err,) = side.execute(
                "SELECT last_error FROM queue WHERE destination_name='OB_A'"
            ).fetchone()
            side.execute("UPDATE queue SET last_error=? WHERE destination_name='OB_B'", (a_err,))
            side.commit()
        finally:
            side.close()
        exc = await _raise_from(store.outbox_payloads_for(mid))
        assert _frames_hold(exc.__traceback__, "SYNTH-BODY-B20027") == []
    finally:
        await store.close()


def _live(row_id: str) -> dict[str, Any]:
    return {
        "id": row_id,
        "status": OutboxStatus.PENDING.value,
        "payload": "sealed",
        "body_ref": None,
        "last_error": "sealed",
    }


async def test_postgres_payloads_for_drops_opened_bodies_before_raising() -> None:
    async def _fetchall(_sql: str, *_args: Any) -> list[dict[str, Any]]:
        return [_live("q1"), _live("q2")]

    async def _open_queue_body(_conn: Any, _row: Any, *, alert: bool) -> str:
        return BODY

    def _decode_record(row: dict[str, Any], *_a: Any) -> dict[str, Any]:
        if row["id"] == "q2":
            raise CipherError("last_error does not open")
        return dict(row)

    stub = SimpleNamespace(
        _fetchall=_fetchall,
        _cipher=None,
        _open_queue_body=_open_queue_body,
        _decode_record=_decode_record,
    )
    exc = await _raise_from(PostgresStore.outbox_payloads_for(stub, "m1"))  # type: ignore[arg-type]
    assert _frames_hold(exc.__traceback__, "SYNTH-BODY-B20027") == []


async def test_sqlserver_payloads_for_drops_opened_bodies_before_raising() -> None:
    async def _fetchall(_sql: str, _params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        return [_live("q1"), _live("q2")]

    @asynccontextmanager
    async def _acquire() -> AsyncIterator[object]:
        yield object()

    @asynccontextmanager
    async def _cursor(_conn: Any) -> AsyncIterator[object]:
        yield object()

    async def _open_queue_body(_cur: Any, _row: Any, *, alert: bool) -> str:
        return BODY

    calls = {"n": 0}

    async def _adec(value: Any, *, aad: bytes) -> Any:
        calls["n"] += 1
        if calls["n"] == 2:
            raise CipherError("last_error does not open")
        return value

    async def _noop(_conn: Any, **_k: Any) -> None:
        return None

    stub = SimpleNamespace(
        _fetchall=_fetchall,
        _acquire=_acquire,
        _cursor=_cursor,
        _open_queue_body=_open_queue_body,
        _adec=_adec,
        _commit_read=_noop,
        _rollback_or_discard=_noop,
    )
    exc = await _raise_from(SqlServerStore.outbox_payloads_for(stub, "m1"))  # type: ignore[arg-type]
    assert _frames_hold(exc.__traceback__, "SYNTH-BODY-B20027") == []
