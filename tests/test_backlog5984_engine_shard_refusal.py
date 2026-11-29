# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5984 / #5751: engine shards over a store that cannot converge transform state are refused
at start, keyed on the topology (decision d20261129T034300086-774279).

Each engine shard is its own process with its own transform-state cache, so over a store whose
``converges_transform_state`` is false (SQLite, SQL Server) a sibling's ``state_get`` would serve the
state it loaded at its own start, for as long as it ran. Before, the engine logged one WARNING and ran
anyway. Now the engine refuses the graph in ``add_registry``, before a runner exists, and
``supervise`` refuses the fleet before it spawns anything. Topologies the decision leaves alone still
start: one engine, a single-shard config, a cluster node (its standby re-reads the cache on
promotion), and engine shards over Postgres. The live SQL Server arm is
tests/test_sqlserver_engine_shard_state_refusal.py.
"""

from __future__ import annotations

import textwrap
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings, StoreBackend
from messagefoundry.config.wiring import WiringError, load_config
from messagefoundry.pipeline import supervisor
from messagefoundry.pipeline.cluster import NullCoordinator
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.sharding import (
    filter_registry_for_shard,
    require_converging_transform_state,
)
from messagefoundry.store.base import backend_converges_transform_state
from messagefoundry.store.postgres import PostgresStore
from messagefoundry.store.sqlserver import SqlServerStore
from messagefoundry.store.store import MessageStore


def _graph(cfgdir: Path, tmp_path: Path, shards: tuple[str | None, ...]) -> Path:
    """One File inbound per entry of ``shards`` (``None`` = untagged), one router, one handler."""
    cfgdir.mkdir()
    lines = ["from messagefoundry import inbound, outbound, router, handler, Send, File"]
    for i, shard in enumerate(shards):
        inbox = tmp_path / f"in-{i}"
        inbox.mkdir()
        tag = f", shard={shard!r}" if shard else ""
        lines.append(
            f"inbound('in{i}', File(directory={str(inbox)!r}, pattern='*.hl7', poll_seconds=0.05),"
            f" router='r'{tag})"
        )
    lines.append(f"outbound('out', File(directory={str(tmp_path / 'out')!r}, filename='x.hl7'))")
    body = textwrap.dedent(
        """
        @router('r')
        def route(msg):
            return ['h']

        @handler('h')
        def handle(msg):
            return Send('out', msg)
        """
    )
    (cfgdir / "c.py").write_text("\n".join(lines) + "\n" + body, encoding="utf-8")
    return cfgdir


async def _engine(tmp_path: Path, **kw: Any) -> Engine:
    return await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.05,
        egress_settings=EgressSettings(deny_by_default=False),
        **kw,
    )


class _ClusterCoordinator(NullCoordinator):
    """A cluster node that leads at once, so ``start`` brings its graph up."""

    def __init__(self) -> None:
        super().__init__(node_id="n1")

    def is_leader(self) -> bool:
        return True

    def is_clustered(self) -> bool:
        return True

    def reclaims_inflight(self) -> bool:
        return True


async def test_an_engine_shard_over_sqlite_is_refused_naming_cause_and_remedy(
    tmp_path: Path,
) -> None:
    """Red on origin/main: add_registry accepted the graph and start() only warned."""
    cfg = _graph(tmp_path / "cfg", tmp_path, ("a", "b"))
    eng = await _engine(tmp_path)
    try:
        assert eng.store.converges_transform_state is False
        with pytest.raises(WiringError) as caught:
            eng.add_registry(filter_registry_for_shard(load_config(cfg), "a"))
        text = str(caught.value)
        assert "2 engine shards (a / b)" in text
        assert "'sqlite' store" in text
        assert "cannot share transform state" in text  # the cause
        assert "Refusing to start" in text
        assert "[store].backend = 'postgres'" in text  # the remedy, both halves
        assert "run the config as one engine" in text
        assert eng.registry_runner is None  # no runner was built
    finally:
        await eng.stop()


async def test_the_same_engine_shard_over_a_converging_store_starts(tmp_path: Path) -> None:
    """The control: the refusal keys on the store's flag, not on sharding as such."""
    cfg = _graph(tmp_path / "cfg", tmp_path, ("a", "b"))
    eng = await _engine(tmp_path)
    try:
        eng.store.converges_transform_state = True  # the Postgres profile
        eng.add_registry(filter_registry_for_shard(load_config(cfg), "a"))
        await eng.start()
        assert eng.registry_runner is not None and eng.registry_runner.running
    finally:
        await eng.stop()


@pytest.mark.parametrize("shards", [(None,), ("a",), ("a", "a")])
async def test_one_engine_over_sqlite_still_starts(
    tmp_path: Path, shards: tuple[str | None, ...]
) -> None:
    """An untagged config and a single-shard config are one process, so nothing is refused."""
    cfg = _graph(tmp_path / "cfg", tmp_path, shards)
    eng = await _engine(tmp_path)
    try:
        reg = load_config(cfg)
        if shards[0] is not None:
            reg = filter_registry_for_shard(reg, shards[0])
        eng.add_registry(reg)
        await eng.start()
        assert eng.registry_runner is not None and eng.registry_runner.running
    finally:
        await eng.stop()


async def test_a_cluster_node_over_a_non_converging_store_still_starts(tmp_path: Path) -> None:
    """The decision refuses engine shards; a cluster's standby re-reads the cache on promotion."""
    cfg = _graph(tmp_path / "cfg", tmp_path, (None,))
    eng = await _engine(tmp_path, coordinator=_ClusterCoordinator())
    try:
        assert eng.store.converges_transform_state is False
        eng.add_registry(load_config(cfg))
        await eng.start()
        assert eng.registry_runner is not None and eng.registry_runner.running  # the leader's graph
    finally:
        await eng.stop()


def test_supervise_refuses_a_sql_server_fleet_before_it_spawns(tmp_path: Path) -> None:
    """Red on origin/main: discover_shard_specs built a spec per engine shard over SQL Server."""
    cfg = _graph(tmp_path / "cfg", tmp_path, ("a", "b"))
    with pytest.raises(ValueError, match="cannot share transform state") as caught:
        supervisor.discover_shard_specs(
            str(cfg), store_backend=StoreBackend.SQLSERVER, db_base="m.db", base_port=18800
        )
    assert "'sqlserver' store" in str(caught.value)


def test_supervise_still_builds_a_postgres_fleet_and_a_single_sql_server_shard(
    tmp_path: Path,
) -> None:
    (tmp_path / "t").mkdir()
    two = _graph(tmp_path / "two", tmp_path / "t", ("a", "b"))
    specs = supervisor.discover_shard_specs(
        str(two), store_backend=StoreBackend.POSTGRES, db_base="m.db", base_port=18800
    )
    assert {s.shard for s in specs} == {"a", "b"}
    (tmp_path / "o").mkdir()
    one = _graph(tmp_path / "one", tmp_path / "o", ("a",))
    specs = supervisor.discover_shard_specs(
        str(one), store_backend=StoreBackend.SQLSERVER, db_base="m.db", base_port=18800
    )
    assert [s.shard for s in specs] == ["a"]


def test_the_offline_twin_reads_each_store_class_flag() -> None:
    """One authority: the supervisor answers from the flag each store class carries."""
    assert backend_converges_transform_state(StoreBackend.POSTGRES) is (
        PostgresStore.converges_transform_state
    )
    assert backend_converges_transform_state(StoreBackend.SQLSERVER) is (
        SqlServerStore.converges_transform_state
    )
    assert backend_converges_transform_state(StoreBackend.SQLITE) is (
        MessageStore.converges_transform_state
    )
    # What the refusal rests on today; a SQL Server state_version would flip the middle one.
    assert PostgresStore.converges_transform_state is True
    assert SqlServerStore.converges_transform_state is False
    assert MessageStore.converges_transform_state is False


def test_the_guard_is_a_no_op_for_one_engine_shard_or_a_converging_store() -> None:
    def never() -> bool:
        raise AssertionError("one engine shard must not read the flag")

    require_converging_transform_state(StoreBackend.SQLSERVER, ["a"], converges=never)
    require_converging_transform_state(StoreBackend.SQLSERVER, ["a", "a"], converges=never)
    require_converging_transform_state(StoreBackend.POSTGRES, ["a", "b"], converges=lambda: True)
    with pytest.raises(ValueError, match="3 engine shards"):
        require_converging_transform_state(
            StoreBackend.SQLSERVER, ["c", "a", "b"], converges=lambda: False
        )


@pytest.mark.parametrize("dry_run", [True, False])
async def test_a_first_load_reload_refuses_an_engine_shard_before_any_other_step(
    tmp_path: Path, dry_run: bool
) -> None:
    """`serve --shard a` started with no graph: a reload (dry run included) refuses right after the
    shard filter, so a dry run cannot report success for a graph the real reload refuses."""
    cfg = _graph(tmp_path / "cfg", tmp_path, ("a", "b"))
    eng = await _engine(tmp_path, registry_filter=lambda reg: filter_registry_for_shard(reg, "a"))
    try:
        await eng.start()
        with pytest.raises(WiringError, match="cannot share transform state"):
            await eng.reload(cfg, dry_run=dry_run)
        assert eng.registry_runner is None
    finally:
        await eng.stop()
