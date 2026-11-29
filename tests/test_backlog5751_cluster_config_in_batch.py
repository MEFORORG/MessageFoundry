# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5751 item 1 (Argon S02-16): the coordinator's own DDL creates ``cluster_config``.

Postgres stated ``cluster_config`` and its two digest columns in ``_SCHEMA`` but outside
``CLUSTER_SCHEMA``, the tuple ``DbCoordinator._ensure_nodes_table`` runs under ``auto``. So the
coordinator healed ``nodes`` and ``leader_lease`` but not the table its config-version reads and
bumps use, while SQL Server's ``CLUSTER_SCHEMA`` carries all three. Both backends now state it in
``CLUSTER_SCHEMA``, which each batch still extends, so the store batch creates it as before.
"""

from __future__ import annotations

import types
from typing import Any

import pytest

from messagefoundry.pipeline.cluster import DbCoordinator
from messagefoundry.store import postgres, sqlserver

_GUARDED_CREATE = {
    "postgres": "CREATE TABLE IF NOT EXISTS cluster_config (",
    "sqlserver": "IF OBJECT_ID(N'cluster_config', N'U') IS NULL CREATE TABLE cluster_config (",
}
_MODULES = {"postgres": postgres, "sqlserver": sqlserver}


def _flat(statements: Any) -> list[str]:
    return [" ".join(s.split()) for s in statements]


@pytest.mark.parametrize("backend", sorted(_MODULES))
def test_the_cluster_schema_creates_cluster_config_and_its_digest_columns(backend: str) -> None:
    module: types.ModuleType = _MODULES[backend]
    cluster = _flat(module.CLUSTER_SCHEMA)
    assert any(s.startswith(_GUARDED_CREATE[backend]) for s in cluster), backend
    for column in ("config_digest", "config_digest_version"):
        # A gated add for an existing table, on Postgres; SQL Server's COL_LENGTH guard.
        assert any("cluster_config" in s and column in s and "ADD" in s for s in cluster), column
    # The batch still carries the whole tuple, so the store open creates the table as before.
    batch = _flat(module._SCHEMA)
    start = batch.index(cluster[0])
    assert batch[start : start + len(cluster)] == cluster, backend


async def test_the_postgres_coordinator_ddl_creates_cluster_config() -> None:
    """The coordinator's own DDL path, run against a recording pool: under ``auto`` it now issues the
    cluster_config create, with the nodes create beside it as the positive control."""
    executed: list[str] = []

    class _Tx:
        async def __aenter__(self) -> None:
            return None

        async def __aexit__(self, *exc: object) -> None:
            return None

    class _Conn:
        def transaction(self) -> _Tx:
            return _Tx()

        async def execute(self, sql: str, *args: Any) -> None:
            executed.append(" ".join(sql.split()))

    class _Pool:
        async def acquire(self, timeout: float | None = None) -> _Conn:
            return _Conn()

        async def release(self, conn: _Conn, timeout: float | None = None) -> None:
            return None

    coordinator = DbCoordinator(_Pool(), "node-1")
    await coordinator._ensure_nodes_table()
    assert any(s.startswith("CREATE TABLE IF NOT EXISTS nodes (") for s in executed)
    assert any(s.startswith(_GUARDED_CREATE["postgres"]) for s in executed)
