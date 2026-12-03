# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""The SQLite claims keep their order, bound their limits and stay inside SQLite's bound-variable
limit, and the server claims refuse a negative limit too (BACKLOG #5723 item 1, S05-72).

SQLite runs against a real store. The server backends run offline, on an instance built with no
pool or settings, so the refusal is shown to come before any statement.
"""

from __future__ import annotations

import pathlib
import sqlite3
from typing import Any

import pytest

from messagefoundry.store import MessageStore
from messagefoundry.store.crypto import AesGcmCipher, generate_key, make_cipher
from tests.test_claim_transient_open import _DEST, _OutageCipher, _side

_LANE = "IB_T"


async def _open(tmp_path: pathlib.Path, n: int = 3) -> tuple[MessageStore, _OutageCipher]:
    inner = make_cipher(generate_key(), write_v2=True)
    assert isinstance(inner, AesGcmCipher)
    cipher = _OutageCipher(inner)
    store = await MessageStore.open(tmp_path / "claim.db", cipher=cipher)  # type: ignore[arg-type]
    for k in range(n):
        await store.enqueue_message(channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}")])
    return store, cipher


def _rows(tmp_path: pathlib.Path) -> list[tuple[str, int]]:
    return [
        (str(s), int(a))
        for s, a in _side(
            tmp_path / "claim.db",
            "SELECT status, attempts FROM queue WHERE destination_name=? ORDER BY rowid",
            (_DEST,),
        )
    ]


# --- SQLite: order, limits and the bound-variable limit (S05-72) -----------------------------------


async def test_claim_ready_returns_rows_in_due_order(tmp_path: pathlib.Path) -> None:
    """``claim_ready`` picks the rows due first, and returns them in that order rather than in
    whatever order the re-read of the claimed ids yields."""
    store, _cipher = await _open(tmp_path, 0)
    try:
        await store.enqueue_message(
            channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}") for k in range(8)]
        )
        # The later the row was enqueued, the sooner it falls due; all are due now.
        _side(tmp_path / "claim.db", "UPDATE queue SET next_attempt_at=1000.0-rowid")
        items = await store.claim_ready(10, destination_name=_DEST)
        assert [i.payload for i in items] == [f"B{k}" for k in reversed(range(8))]
    finally:
        await store.close()


async def test_a_negative_limit_claims_nothing_and_is_refused(tmp_path: pathlib.Path) -> None:
    """SQLite reads a negative ``LIMIT`` as no limit, so a negative claim limit would claim every
    due row of the stage. The claims refuse it, as Postgres refuses a negative ``LIMIT``, and leave
    every row as it was."""
    store, _cipher = await _open(tmp_path)
    try:
        with pytest.raises(ValueError, match="limit"):
            await store.claim_ready(-1)
        with pytest.raises(ValueError, match="limit"):
            await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=-1)
        assert _rows(tmp_path) == [("pending", 0)] * 3
    finally:
        await store.close()


async def test_the_pooled_claim_refuses_a_lane_limit_below_one(tmp_path: pathlib.Path) -> None:
    """The check is an explicit refusal, not an ``assert`` that ``python -O`` strips."""
    store, _cipher = await _open(tmp_path)
    try:
        for bad in (0, -1):
            with pytest.raises(ValueError, match="per_lane_limit"):
                await store.claim_fifo_heads("ingress", [_LANE], per_lane_limit=bad)
    finally:
        await store.close()


_FEW_VARIABLES = 600  # below the claimed-row count, above the claim's own id chunk


async def _limit_variables(store: MessageStore) -> None:
    """Lower the connection's bound-variable limit, as an older SQLite build (999 before 3.32)
    sets it, so a claim of more rows than the limit is reached with a few hundred rows."""
    db: Any = store._db
    await db._execute(db._conn.setlimit, sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER, _FEW_VARIABLES)


@pytest.mark.parametrize("batch", [False, True], ids=["claim_ready", "claim_next_fifo_batch"])
async def test_a_claim_larger_than_the_variable_limit_still_claims(
    tmp_path: pathlib.Path, batch: bool
) -> None:
    store, _cipher = await _open(tmp_path, 0)
    try:
        n = _FEW_VARIABLES + 100
        await store.enqueue_message(
            channel_id="IB", raw="MSH|r", deliveries=[(_DEST, f"B{k}") for k in range(n)]
        )
        await _limit_variables(store)
        if batch:
            items = await store.claim_next_fifo_batch(_DEST, stage="outbound", limit=n + 10)
            assert [i.payload for i in items] == [f"B{k}" for k in range(n)]  # lane order kept
        else:
            items = await store.claim_ready(n + 10, destination_name=_DEST)
            assert sorted(i.payload for i in items) == sorted(f"B{k}" for k in range(n))
        assert _rows(tmp_path) == [("inflight", 1)] * n
    finally:
        await store.close()


async def test_a_pooled_claim_larger_than_the_variable_limit_still_claims(
    tmp_path: pathlib.Path,
) -> None:
    store, _cipher = await _open(tmp_path, 0)
    try:
        n = _FEW_VARIABLES + 100
        for t in range(n):
            await store.enqueue_ingress(channel_id=_LANE, raw=f"MSH|{t}", now=100.0 + t)
        await _limit_variables(store)
        heads = await store.claim_fifo_heads("ingress", [_LANE], per_lane_limit=n + 10)
        assert [i.payload for i in heads.by_lane[_LANE]] == [f"MSH|{t}" for t in range(n)]
    finally:
        await store.close()


# --- the server backends, offline --------------------------------------------------------------------


def _bare_server_store(backend: str) -> Any:
    """A server store built with no pool, settings or cipher: any statement the claim tried to run
    would fail on a missing attribute, so only a refusal made first raises ``ValueError``."""
    if backend == "postgres":
        from messagefoundry.store.postgres import PostgresStore  # noqa: PLC0415

        return PostgresStore.__new__(PostgresStore)
    from messagefoundry.store.sqlserver import SqlServerStore  # noqa: PLC0415

    return SqlServerStore.__new__(SqlServerStore)


@pytest.mark.parametrize("backend", ["postgres", "sqlserver"])
async def test_a_server_claim_refuses_a_negative_limit(backend: str) -> None:
    """The server claims refuse a negative limit before any statement runs, as SQLite does."""
    store = _bare_server_store(backend)
    with pytest.raises(ValueError, match="limit"):
        await store.claim_ready(-1, stage="ingress", channel_id=_LANE)
    with pytest.raises(ValueError, match="limit"):
        await store.claim_next_fifo_batch(_LANE, stage="ingress", limit=-1)
