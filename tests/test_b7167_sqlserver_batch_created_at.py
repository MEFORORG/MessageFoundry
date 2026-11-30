# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7167: SQL Server's batch FIFO claim carries each row's ``created_at``, checked offline.

The runner builds every router and transform ``RunContext`` with ``ingest_time=item.created_at``, so
the ingest time a Router or Handler reads through ``current_ingest_time()`` (ADR 0009) is the claimed
item's ``created_at``. ``SqlServerStore.claim_next_fifo_batch`` left ``inserted.created_at`` out of its
OUTPUT, so on a SQL Server store with ``claim_mode = "per_lane"`` and ``fifo_claim_batch`` above 1 that
value would be ``None`` inside a live run, while the single FIFO claim and ``claim_fifo_heads`` carried
it.

The live proof is ``tests/test_batch_claim_fifo.py::test_batch_items_carry_the_rows_created_at``, which
runs on SQL Server only on the CI leg that sets ``MEFOR_TEST_SQLSERVER``. This file runs everywhere: a
fake cursor answers the claim's UPDATE with exactly the columns its OUTPUT clause names, the way the
server does, so an OUTPUT that omits ``created_at`` fails here: on the base it yielded items whose
``created_at`` was ``None``, and with the decode in place it would raise ``KeyError``.
"""

from __future__ import annotations

import re
from typing import Any

from messagefoundry.store import Stage
from messagefoundry.store.sqlserver import SqlServerStore
from tests.test_sqlserver_sync_handoff_offline import _acm, _bare_store, _FakeAsyncConn

_OUTPUT = re.compile(r"\bOUTPUT (?P<cols>.+?) WHERE ")

#: The lane's PENDING rows, oldest first. Distinct enqueue times, so a swapped or missing value shows.
_ROWS: list[dict[str, Any]] = [
    {
        "id": f"row-{i}",
        "message_id": f"msg-{i}",
        "channel_id": "IB_T",
        "destination_name": None,
        "handler_name": None,
        "payload": f"body-{i}",
        "attempts": 1,
        "created_at": 1_000.0 + i,
        "seq": 10 + i,
        "next_attempt_at": 0.0,
    }
    for i in range(3)
]


class _OutputCursor:
    """Answers the batch claim's two statements, the locking SELECT and then the UPDATE ... OUTPUT, and
    the single claim's one, projecting only the columns an OUTPUT clause names (as SQL Server does)."""

    def __init__(self) -> None:
        self.sql: list[str] = []
        self.description: list[tuple[str]] | None = None
        self._rows: list[tuple[Any, ...]] = []

    async def execute(self, sql: str, params: Any = ()) -> None:
        self.sql.append(sql)
        if sql.startswith("SELECT TOP"):
            cols = ["id", "next_attempt_at", "seq"]
            picked = _ROWS
        else:
            match = _OUTPUT.search(sql)
            assert match is not None, sql
            cols = [c.strip().removeprefix("inserted.") for c in match.group("cols").split(",")]
            if sql.startswith("WITH head AS"):  # the single claim: the lane's head alone
                picked = _ROWS[:1]
            else:
                ids = set(params)
                # Out of seq order on purpose: OUTPUT promises no order, and the claim re-sorts.
                picked = [r for r in reversed(_ROWS) if r["id"] in ids]
        self.description = [(c,) for c in cols]
        self._rows = [tuple(r[c] for c in cols) for r in picked]

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows


def _store(cur: _OutputCursor) -> SqlServerStore:
    store = _bare_store()
    store._leader_epoch = None
    store._acquire = _acm(_FakeAsyncConn())  # type: ignore[method-assign]
    store._cursor = _acm(cur)  # type: ignore[method-assign]
    # The body is not under test; the identity open would want a sealed cell.
    store._open_claimed = lambda d, stage: d["payload"]  # type: ignore[method-assign]
    return store


async def test_the_batch_claim_projects_created_at() -> None:
    cur = _OutputCursor()
    items = await _store(cur).claim_next_fifo_batch(
        "IB_T", now=2_000.0, stage=Stage.INGRESS.value, limit=8
    )
    update = cur.sql[-1]
    assert update.startswith("UPDATE queue SET status=")
    assert "inserted.created_at" in update
    assert [it.id for it in items] == ["row-0", "row-1", "row-2"]  # seq order, re-sorted
    # Positive control: the fake decodes the other OUTPUT columns, so a None below is the projection.
    assert [it.payload for it in items] == ["body-0", "body-1", "body-2"]
    assert [it.created_at for it in items] == [1_000.0, 1_001.0, 1_002.0]


async def test_the_batch_claim_projects_what_the_single_claim_does() -> None:
    """The batch OUTPUT carries every column the single FIFO claim's OUTPUT carries, plus ``seq``."""
    batch_cur = _OutputCursor()
    await _store(batch_cur).claim_next_fifo_batch(
        "IB_T", now=2_000.0, stage=Stage.INGRESS.value, limit=8
    )
    single_cur = _OutputCursor()
    single = await _store(single_cur).claim_next_fifo(
        "IB_T", now=2_000.0, stage=Stage.INGRESS.value
    )
    assert single is not None and single.created_at is not None  # control: the single claim has it

    def output_cols(sql: str) -> set[str]:
        match = _OUTPUT.search(sql)
        assert match is not None, sql
        return {c.strip() for c in match.group("cols").split(",")}

    assert output_cols(batch_cur.sql[-1]) == output_cols(single_cur.sql[-1]) | {"inserted.seq"}
