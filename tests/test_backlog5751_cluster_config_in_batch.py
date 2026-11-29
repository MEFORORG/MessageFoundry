# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5751 item 1 (Argon S02-16): Postgres states ``cluster_config`` in ``_SCHEMA`` rather
than in ``CLUSTER_SCHEMA``, which ``DbCoordinator._ensure_nodes_table`` runs on its own.

The placement differs from SQL Server's, but no shipped path runs the coordinator's DDL without the
store's batch: ``build_coordinator`` builds a ``DbCoordinator`` only over a store holding a pool,
which exists only once the store has opened, and that open runs (or, under ``external``, verifies)
the whole batch. ``config_version`` also reads ``cluster_config`` before the coordinator starts, so
the table must come from the batch whatever ``CLUSTER_SCHEMA`` holds. These tests pin two of the
facts that reasoning rests on; the open's run or verify of the batch is pinned elsewhere, at least
in ``tests/test_store_privilege_schema_split.py``.
"""

from __future__ import annotations

import types

import pytest

from messagefoundry.pipeline.cluster import NullCoordinator, build_coordinator
from messagefoundry.store import postgres, sqlserver


@pytest.mark.parametrize("module", [postgres, sqlserver], ids=["postgres", "sqlserver"])
def test_the_store_batch_creates_cluster_config(module: types.ModuleType) -> None:
    flat = [" ".join(s.split()) for s in module._SCHEMA]
    creates = ("CREATE TABLE cluster_config (", "CREATE TABLE IF NOT EXISTS cluster_config (")
    assert any(c in s for s in flat for c in creates), module.__name__


def test_a_store_without_a_pool_gets_no_db_coordinator() -> None:
    """No opened store, no pool, so no DbCoordinator that could run CLUSTER_SCHEMA alone."""
    store = types.SimpleNamespace(_settings=None)
    coordinator = build_coordinator(store, types.SimpleNamespace(enabled=True))
    assert isinstance(coordinator, NullCoordinator)
