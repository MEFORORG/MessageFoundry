# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The PostgreSQL stored-body resend takes the origin's finalize lock before it writes the
message's status (BACKLOG #5691), with no live server.

Without the lock, a finalizer that read the origin's queue rows before the resend's new outbound
row was visible could write a terminal status over the resend's ROUTED once the resend commits,
leaving the message terminal with the resend still pending. The finalizer holds that lock while
it reads and writes. The test records the order of the advisory locks and the writes; it was
red before the fix."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from messagefoundry.config.settings import StoreSettings
from messagefoundry.store import postgres as pg
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.queue_tag import QUEUE_TAG_COLUMNS


class _Conn:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    @asynccontextmanager
    async def transaction(self, **_kw: Any) -> AsyncIterator[None]:
        yield

    async def fetchval(self, sql: str, *args: Any) -> Any:
        self.log.append(sql)
        return "k-1"  # the resend_log claim made the key's row

    async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        self.log.append(sql)
        row: dict[str, Any] = dict.fromkeys(QUEUE_TAG_COLUMNS)
        row.update(destination_name="OB_A", channel_id="IB_A", payload="sealed", body_ref=None)
        return [row]

    async def execute(self, sql: str, *args: Any) -> str:
        self.log.append(sql)
        return "UPDATE 1"


def _store(log: list[str]) -> PostgresStore:
    store = PostgresStore.__new__(PostgresStore)
    store._settings = StoreSettings()
    conn = _Conn(log)

    @asynccontextmanager
    async def acquire(**_kw: Any) -> AsyncIterator[_Conn]:
        yield conn

    async def advisory(_conn: Any, classid: int, key: str, **_kw: Any) -> None:
        log.append(f"lock {classid} {key}")

    async def open_body(_conn: Any, _row: Any) -> str:
        return "MSH|^~\\&|"

    async def insert_outbound(*_a: Any, **_kw: Any) -> str:
        log.append("insert outbound")
        return "ob-new"

    async def nothing(*_a: Any, **_kw: Any) -> None:
        return None

    store._timed_acquire = acquire  # type: ignore[method-assign,assignment]
    store._advisory_lock = advisory  # type: ignore[method-assign]
    store._open_queue_body = open_body  # type: ignore[method-assign,assignment]
    store._insert_outbound_row = insert_outbound  # type: ignore[method-assign,assignment]
    store._event = nothing  # type: ignore[method-assign,assignment]
    store._append_operator_audit = nothing  # type: ignore[method-assign,assignment]
    return store


async def test_the_stored_body_resend_writes_status_under_the_finalize_lock() -> None:
    log: list[str] = []
    outcome = await _store(log).resend_to(
        message_id="m-1", to="OB_B", idempotency_key="k-1", audit=lambda _o: None
    )
    assert outcome.status == "resent", outcome
    finalize = f"lock {pg._LOCK_CLASS_FINALIZE} {pg._FINALIZE_LOCK_PREFIX}m-1"
    lane = next(
        i for i, s in enumerate(log) if s.startswith(f"lock {pg._LOCK_CLASS_OUTBOUND_LANE}")
    )
    status = next(i for i, s in enumerate(log) if s.startswith("UPDATE messages SET status"))
    assert finalize in log, log
    held = log.index(finalize)
    assert lane < held < status, log  # lane before finalize, and both before the write
    assert held < log.index("insert outbound"), log
