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
from tests._store_audit import no_operator_audit


class _Conn:
    def __init__(self, log: list[str]) -> None:
        self.log = log
        self.isolation: list[Any] = []

    @asynccontextmanager
    async def transaction(self, **kw: Any) -> AsyncIterator[None]:
        self.isolation.append(kw.get("isolation"))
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


def _store(log: list[str]) -> Any:
    store: Any = PostgresStore.__new__(PostgresStore)
    store._settings = StoreSettings()
    conn = _Conn(log)
    store.test_conn = conn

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

    store._timed_acquire = acquire
    store._advisory_lock = advisory
    store._open_queue_body = open_body
    store._insert_outbound_row = insert_outbound
    store._event = nothing
    store._append_operator_audit = nothing
    return store


async def test_the_stored_body_resend_writes_status_under_the_finalize_lock() -> None:
    log: list[str] = []
    store = _store(log)
    outcome = await store.resend_to(
        message_id="m-1", to="OB_B", idempotency_key="k-1", audit=no_operator_audit
    )
    assert outcome.status == "resent", outcome
    # Pinned like the finalizer's: a REPEATABLE READ default would fail the write after the wait.
    assert store.test_conn.isolation == [pg._FINALIZE_ISOLATION], store.test_conn.isolation
    finalize = f"lock {pg._LOCK_CLASS_FINALIZE} {pg._FINALIZE_LOCK_PREFIX}m-1"
    lane = next(
        i for i, s in enumerate(log) if s.startswith(f"lock {pg._LOCK_CLASS_OUTBOUND_LANE}")
    )
    status = next(i for i, s in enumerate(log) if s.startswith("UPDATE messages SET status"))
    assert finalize in log, log
    held = log.index(finalize)
    assert lane < held < status, log  # lane before finalize, and both before the write
    # After the payload and event seals, so the lock never waits on the cipher.
    assert log.index("insert outbound") < held, log


async def test_a_setmeta_handoff_writes_the_metadata_after_the_finalizer() -> None:
    """The transform handoff's SetMeta write locks the message row. It now runs after the
    finalizer, which takes the finalize lock first, the order resend_to and every finalizer use, so
    the two cannot deadlock. Red before: the metadata UPDATE ran before the finalizer."""
    log: list[str] = []
    store = _store(log)

    async def fetchrow(sql: str, *args: Any) -> None:
        log.append(sql)
        return None  # no stored metadata: the merge starts from an empty bag

    async def seal(value: str, **_kw: Any) -> str:
        return value

    async def finalizer(_conn: Any, message_id: str, _now: float) -> None:
        log.append(f"finalize {message_id}")

    store.test_conn.fetchrow = fetchrow
    store._aenc = seal
    store._maybe_finalize_message = finalizer
    store._cluster_state_convergence = False
    store._publish_state_cache = lambda _applied: None
    store._record_own_state_bumps = lambda _bumped: None
    done = await store.transform_handoff(
        routed_id="r-1",
        message_id="m-1",
        channel_id="IB_A",
        deliveries=[("OB_B", "MSH|^~\\&|")],
        meta_ops=[("k", "v")],
    )
    assert done is True
    meta = next(i for i, s in enumerate(log) if s.startswith("UPDATE messages SET metadata"))
    assert log.index("finalize m-1") < meta, log


async def test_a_preset_upsert_holds_the_owner_account_row_first() -> None:
    """BACKLOG #5671: the preset upsert takes its owner's account row FOR SHARE before it writes
    the preset, and after its criteria seal, so the lock never waits on the cipher; it reads the
    preset again under the lock. Red before: no account row lock."""
    log: list[str] = []
    store = _store(log)

    async def seal(value: str, **_kw: Any) -> str:
        return value

    async def seal_logged(value: str, **_kw: Any) -> str:
        log.append("seal")
        return value

    store._aenc = seal_logged
    await store.upsert_search_preset(
        preset_id="p-1",
        owner_user_id="u-1",
        name="n",
        criteria='{"q": 1, "target": "both", "limit": 50}',
    )
    held = log.index("SELECT 1 FROM users WHERE id=$1 FOR SHARE")
    assert log.index("seal") < held, log
    reads = [i for i, s in enumerate(log) if s.startswith("SELECT id FROM search_presets")]
    write = next(i for i, s in enumerate(log) if s.startswith("UPDATE search_presets"))
    assert reads[0] < held < reads[1] < write, log
