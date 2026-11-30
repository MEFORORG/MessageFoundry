# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #7167, root cause: SQL Server's batched FIFO claim carries ``created_at``.

``SqlServerStore.claim_next_fifo_batch`` left ``inserted.created_at`` out of its OUTPUT, so every
item it returned had ``created_at=None``. The worker publishes that value as the run's ingest time,
so on a SQL Server store with ``fifo_claim_batch > 1`` a Router or Handler calling
``current_ingest_time()`` would have read ``None`` inside a live run, where the single claim, the
pooled ``claim_fifo_heads`` and the SQLite and Postgres claims all give the row's timestamp.

The live-server twin is ``tests/test_batch_claim_fifo.py``'s backend-parametrized
``test_batch_items_carry_created_at_like_the_single_claim``, which runs on the hosted
``sqlserver-store`` legs. This file runs everywhere: a fake cursor answers each statement with exactly
the columns its OUTPUT clause names, as SQL Server would, so a column the claim does not project is
absent from the row it decodes.
"""

from __future__ import annotations

import re
from typing import Any

from messagefoundry.config.settings import StoreSettings
from messagefoundry.store import Stage
from messagefoundry.store.crypto import IdentityCipher
from messagefoundry.store.sqlserver import SqlServerStore
from tests.test_sqlserver_sync_handoff_offline import _acm

_ROWS: dict[str, dict[str, Any]] = {
    f"row-{i}": {
        "id": f"row-{i}",
        "message_id": f"m{i}",
        "channel_id": "IB_LANE",
        "destination_name": None,
        "handler_name": None,
        "payload": f"body {i}",
        "attempts": 1,
        "seq": i,
        "created_at": 1000.0 + i,
        "next_attempt_at": 0.0,
    }
    for i in (1, 2, 3)
}

_OUTPUT = re.compile(r"OUTPUT (.*?) WHERE", re.S)


class _Cursor:
    """Answers the lock SELECT and the claiming UPDATE the way SQL Server would."""

    def __init__(self) -> None:
        self.description: list[tuple[str]] | None = None
        self._rows: list[tuple[Any, ...]] = []

    async def execute(self, sql: str, params: Any = ()) -> None:
        if sql.startswith("SELECT TOP"):
            cols = ["id", "next_attempt_at", "seq"]
        elif sql.startswith("UPDATE queue SET status"):
            match = _OUTPUT.search(sql)
            assert match is not None, sql
            cols = [c.strip().removeprefix("inserted.") for c in match.group(1).split(",")]
        else:
            raise AssertionError(f"unexpected statement {sql!r}")
        self.description = [(c,) for c in cols]
        self._rows = [tuple(row[c] for c in cols) for row in _ROWS.values()]

    async def fetchall(self) -> list[tuple[Any, ...]]:
        return self._rows

    async def close(self) -> None:
        pass


class _Conn:
    async def commit(self) -> None:
        pass

    async def rollback(self) -> None:
        raise AssertionError("the claim rolled back")


def _store(cur: _Cursor) -> SqlServerStore:
    store = object.__new__(SqlServerStore)
    store._settings = StoreSettings()
    store._cipher = IdentityCipher()
    store.committed_txns = 0
    store._leader_epoch = None
    store._lease_key = None
    store._acquire = _acm(_Conn())  # type: ignore[method-assign]
    store._cursor = _acm(cur)  # type: ignore[method-assign]
    return store


async def test_every_batch_claimed_item_carries_its_rows_created_at() -> None:
    items = await _store(_Cursor()).claim_next_fifo_batch(
        "IB_LANE", now=5.0, stage=Stage.INGRESS.value, limit=8
    )
    assert [it.id for it in items] == ["row-1", "row-2", "row-3"]
    assert [it.created_at for it in items] == [1001.0, 1002.0, 1003.0]
