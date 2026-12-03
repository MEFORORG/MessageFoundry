# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5730, #5731 and #5732: replay, dead-letter replay and purge against concurrent work.

The behaviour runs here on SQLite, and on Postgres and SQL Server through
``tests/_replay_cancel_race_contract`` in their gated suites. The structural half below parses the
three backends' source, so it runs on every leg, including a laptop where the server suites skip:

- ``replay`` and ``replay_dead`` on the server backends take the per-message finalize lock before
  they write ``messages.status``, as every finalizer does, so a finalizer running at the same time
  cannot overwrite the replay's status with one computed from the rows before the replay;
- the SQL Server replays and purge count from an ``OUTPUT`` rowset, never ``cursor.rowcount``,
  which a session-wide ``SET NOCOUNT ON`` reports as ``-1``;
- every purge ``UPDATE`` carries a status term, so a row a worker claimed, delivered or
  dead-lettered after the purge chose it is not overwritten to ``cancelled``;
- the SQLite replays and purge read and write inside one ``BEGIN IMMEDIATE`` transaction, so an
  engine shard in another process cannot commit between the read that decides and the write.
"""

from __future__ import annotations

import ast
import sqlite3

import pytest

from messagefoundry.store import MessageStatus, OutboxStatus
from messagefoundry.store.store import MessageStore
from tests._ast_sites import call_sites, keyword_value
from tests._replay_cancel_race_contract import (
    assert_cancel_skips_a_claimed_row_and_cancels_the_rest,
    assert_replay_leaves_an_inflight_sibling_alone,
    assert_replay_still_resends_a_settled_message,
)
from tests._store_audit import no_purge_audit
from tests.test_replay_erased_body_scope import _method, _parsed, _statements


@pytest.fixture
async def store(tmp_path):
    s = await MessageStore.open(tmp_path / "test.db")
    yield s
    await s.close()


# --- behaviour, SQLite ---------------------------------------------------------------------------


async def test_replay_leaves_an_inflight_sibling_alone(store: MessageStore) -> None:
    await assert_replay_leaves_an_inflight_sibling_alone(store)


async def test_replay_still_resends_a_settled_message(store: MessageStore) -> None:
    await assert_replay_still_resends_a_settled_message(store)


async def test_cancel_skips_a_claimed_row_and_cancels_the_rest(store: MessageStore) -> None:
    await assert_cancel_skips_a_claimed_row_and_cancels_the_rest(store)


async def test_purge_deeper_than_the_bound_variable_limit(store: MessageStore) -> None:
    """A purge must not bind one parameter per row. The library's limit varies by build (999 on an
    old system SQLite), so the test lowers this connection's limit below the lane's depth rather
    than enqueue tens of thousands of rows. The limit applies to the writer connection, which runs
    every statement of the purge; the enqueues happen before it is lowered."""
    depth, limit = 120, 100
    mids = [
        await store.enqueue_message(
            channel_id="IB", raw="x", deliveries=[("OB_DEEP", f"p{i}")], now=100.0 + i
        )
        for i in range(depth)
    ]
    db = store._db
    previous = await db._execute(db._conn.setlimit, sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, limit)
    try:
        cancelled = await store.cancel_queued(None, "OB_DEEP", now=300.0, audit=no_purge_audit)
    finally:
        await db._execute(db._conn.setlimit, sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, previous)
    assert cancelled == depth
    for mid in (mids[0], mids[-1]):
        assert (await store.outbox_for(mid))[0]["status"] == OutboxStatus.CANCELLED.value
        msg = await store.get_message(mid)
        assert msg is not None and msg["status"] == MessageStatus.PROCESSED.value


# --- structure, all three backends ---------------------------------------------------------------

_SERVER = [("postgres.py", "PostgresStore"), ("sqlserver.py", "SqlServerStore")]
_ALL = [("store.py", "MessageStore"), *_SERVER]


@pytest.mark.parametrize(("module", "cls_name"), _SERVER)
@pytest.mark.parametrize("method", ["replay", "replay_dead"])
def test_server_replays_take_the_finalize_lock(module: str, cls_name: str, method: str) -> None:
    """BACKLOG #5730 and #5731: the status write happens under the per-message finalize lock, so
    the lock is taken on a line before every ``UPDATE messages SET status`` the method spells."""
    fn = _method(_parsed(module), cls_name, method)
    locks = [c.lineno for c in call_sites(fn, "_lock_finalize_batch")]
    writes = [
        n.lineno
        for n in ast.walk(fn)
        if isinstance(n, ast.Constant)
        and isinstance(n.value, str)
        and n.value.startswith("UPDATE messages SET status")
    ]
    assert writes, f"{cls_name}.{method}: no messages.status write found"
    assert locks and min(locks) < min(writes), (
        f"{cls_name}.{method} writes messages.status without first taking the finalize lock"
    )


@pytest.mark.parametrize("method", ["replay", "replay_dead", "cancel_queued"])
def test_sqlserver_counts_from_output_not_rowcount(method: str) -> None:
    """BACKLOG #5730 and #5731: ``rowcount`` reads ``-1`` under a session-wide NOCOUNT."""
    fn = _method(_parsed("sqlserver.py"), "SqlServerStore", method)
    reads = [n for n in ast.walk(fn) if isinstance(n, ast.Attribute) and n.attr == "rowcount"]
    assert not reads, f"SqlServerStore.{method} reads cursor.rowcount"
    _, statements = _statements("sqlserver.py", "SqlServerStore", method)
    writes = [s for s in statements if "UPDATE queue SET status=" in s or "UPDATE head SET" in s]
    assert writes and all("OUTPUT inserted." in s for s in writes), writes


@pytest.mark.parametrize(("module", "cls_name"), _ALL)
def test_every_purge_update_carries_a_status_term(module: str, cls_name: str) -> None:
    """BACKLOG #5732: the cancel write re-checks ``pending`` itself, beside the SET's own status."""
    _, statements = _statements(module, cls_name, "cancel_queued")
    writes = [s for s in statements if "UPDATE queue SET status=" in s or "UPDATE head SET" in s]
    assert writes, f"{cls_name}.cancel_queued: no cancel UPDATE found"
    unguarded = [s for s in writes if s.count("status=") < 2]
    assert not unguarded, (
        f"{cls_name}.cancel_queued: a cancel UPDATE has no status term: {unguarded}"
    )


@pytest.mark.parametrize("method", ["replay", "replay_dead", "cancel_queued"])
def test_sqlite_decides_and_writes_in_one_immediate_transaction(method: str) -> None:
    """BACKLOG #5730 to #5732: the read that picks the rows and the write share a write lock that
    a writer in another process also honours."""
    fn = _method(_parsed("store.py"), "MessageStore", method)
    immediate = [
        c
        for c in call_sites(fn, "_writer_txn")
        if isinstance(flag := keyword_value(c, "immediate"), ast.Constant) and flag.value is True
    ]
    assert immediate, f"MessageStore.{method} does not hold BEGIN IMMEDIATE over its read and write"
