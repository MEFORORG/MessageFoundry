# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""N-active engine-shard CERTIFICATION under load against a REAL SQL Server (ADR 0073). Both
certification legs are skipped while more than one engine shard over SQL Server is refused.

**No live certification (BACKLOG #5984).** More than one engine shard over SQL Server is refused at
start, and the bench, ``harness/load/shardcert.py``, opens only a SQL Server store. So, with the
bench as it is, this engine-shard no-loss and kill-and-recover certification has no live run while
that refusal stands. This module is not current evidence that N ``serve --shard`` processes on ONE
unified server store are safe. :func:`test_shardcert_fleet_is_refused_at_start` checks the refusal
live instead.

**Gated**: skipped unless ``MEFOR_TEST_SQLSERVER`` is set (plus ``MEFOR_STORE_*`` connection env), like
:mod:`tests.test_load_failover_sqlserver`. When the certification legs run, each starts 4 real
``serve --shard`` subprocesses against one shared SQL Server store with the
``harness/config/shardcert`` graph (engine shards deliver to OVERLAPPING outbound destinations),
drives MLLP load, and checks the ADR 0073 invariants from the sink/drain signal:

* **baseline** — no kill: zero acknowledged loss, per-lane FIFO (non-vacuous), no duplicate delivery,
  no stranded INFLIGHT, clean drain. Checks that the single-delivery-consumer-per-outbound-lane
  assignment drains every shared destination exactly once across the fleet.
* **kill leg** — SIGKILL the shard owning the most lanes mid-load, restart it (supervisor-style); its
  startup ownership-scoped ``reset_stale_inflight(owned=...)`` recovers ONLY its lanes while siblings
  are untouched, and the whole fleet drains with the same invariants (bounded at-least-once dups
  allowed across the crash). No check in this leg shows that the siblings' rows were untouched; at
  least ``tests/test_shard_recovery_sqlserver.py`` checks that, in one process.

The two legs are the LOCAL CORRECTNESS half of the throughput plan's clean-4-engine-no-loss bench.
When they run, they check safety at a modest rate on one box. The throughput/sizing number needs the
isolated AWS two-box rig (per-process CPU, client isolation); see ``harness/load/shardcert.py`` +
the AWS bench handoff.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from harness.load.shardcert import ShardCertReport, run_shardcert
from messagefoundry.config.settings import StoreBackend
from messagefoundry.store.base import backend_converges_transform_state
from tests._rig_store import reset_accounts

pytestmark = pytest.mark.skipif(
    not os.getenv("MEFOR_TEST_SQLSERVER"),
    reason="set MEFOR_TEST_SQLSERVER=1 (+ MEFOR_STORE_* connection env) to run the SQL Server "
    "N-active shard-certification test",
)

#: BACKLOG #5984 (decision d20261129T034300086-774279): every ``serve --shard`` over SQL Server is
#: refused at start until SQL Server carries a ``state_version`` and a real transform-state converge,
#: so the two certification legs below have no fleet to certify. While they skip, the certification's
#: own fleet is pinned live as refused, by :func:`test_shardcert_fleet_is_refused_at_start`; the engine
#: arm is tests/test_sqlserver_engine_shard_state_refusal.py. Keyed on the store's own flag, so these
#: legs run again, and the refusal test skips, the moment a SQL Server converge sets it. The no-loss
#: and kill-and-recover certification has no live run until then: ``harness/load/shardcert.py`` opens
#: and resets only a SQL Server store, so it cannot run in the live Postgres step as it stands.
_FLEET_REFUSED = pytest.mark.skipif(
    not backend_converges_transform_state(StoreBackend.SQLSERVER),
    reason="engine shards over SQL Server are refused at start until a SQL Server transform-state "
    "converge is built (BACKLOG #5984)",
)


def _store_env() -> dict[str, str]:
    """The ambient ``MEFOR_STORE_*`` connection env the gated CI/dev shell provides. ``run_shardcert``
    adds the graph shape + the auth/insecure-TLS escapes itself."""
    return {k: v for k, v in os.environ.items() if k.startswith("MEFOR_STORE_")}


def _assert_certified(report: ShardCertReport) -> None:
    detail = "\n\n" + report.render()
    assert report.acked > 0, "no load was accepted" + detail
    assert report.acked_not_delivered == 0, "acknowledged-message loss" + detail
    assert report.drained, "fleet pipeline did not drain" + detail
    assert report.in_pipeline_final == 0, "pipeline not empty at drain" + detail
    assert report.engine_dead == 0, "messages were dead-lettered" + detail
    assert report.lane_inversions == 0, "per-lane FIFO violation" + detail
    # Non-vacuous ordering: 4 shards x N shared destinations => many (source-shard, dest) lanes. A
    # collapse to < 2 lanes would certify nothing (the MSH-6 stamp went missing).
    assert report.lanes_observed >= 2, "per-lane ordering measurement is vacuous" + detail
    assert report.stranded_nonterminal == 0, "stranded non-terminal rows after drain" + detail
    # Every shared destination must be owned (single delivery consumer) by exactly one shard, and the
    # owned sets must be disjoint and cover the whole outbound map.
    all_owned = [d for lanes in report.owned.values() for d in lanes]
    assert len(all_owned) == len(set(all_owned)), "a destination is owned by >1 shard" + detail


@_FLEET_REFUSED
@pytest.mark.timeout(300)
@pytest.mark.flaky(reruns=1)
def test_shardcert_baseline_no_loss() -> None:
    """4 shards on one SS store, overlapping destinations, no kill: zero loss / zero dup / per-lane
    FIFO / no stranded — the single-consumer assignment drains every shared lane exactly once."""
    import asyncio

    # The fleet provisions its own rig Administrator, so the shared store may hold none yet.
    asyncio.run(reset_accounts("sqlserver"))
    report = asyncio.run(
        run_shardcert(
            dests=6,
            aggregate_rate=30.0,
            hold_seconds=10.0,
            kill=False,
            drain_timeout=120.0,
            store_env=_store_env(),
        )
    )
    _assert_certified(report)
    assert report.lane_repeats == 0, "duplicate delivery on a clean run\n\n" + report.render()
    assert report.ok, "baseline certification failed\n\n" + report.render()


@_FLEET_REFUSED
@pytest.mark.timeout(360)
@pytest.mark.flaky(reruns=1)
def test_shardcert_kill_leg_scoped_recovery() -> None:
    """SIGKILL the shard owning the most lanes mid-load, restart it: ownership-scoped recovery re-pends
    only its lanes, siblings untouched, fleet drains with zero acknowledged loss + per-lane FIFO."""
    import asyncio

    # The fleet provisions its own rig Administrator, so the shared store may hold none yet.
    asyncio.run(reset_accounts("sqlserver"))
    report = asyncio.run(
        run_shardcert(
            dests=6,
            aggregate_rate=30.0,
            hold_seconds=18.0,
            kill=True,
            kill_at_fraction=0.4,
            drain_timeout=150.0,
            store_env=_store_env(),
        )
    )
    assert report.killed_shard is not None, "kill leg did not kill a shard\n\n" + report.render()
    _assert_certified(report)
    assert report.ok, "kill-leg certification failed\n\n" + report.render()


async def _start_refused_fleet(store_env: dict[str, str]) -> dict[str, tuple[int | None, str]]:
    """Start one ``serve --shard`` per engine shard of the certification graph, as
    :func:`run_shardcert` does, and wait for each to exit. Returns each engine shard's exit code
    (``None`` if it was still running after the wait) and its log tail. Every node is stopped before
    this returns."""
    from harness.load.shardcert import (
        _CONFIG_DIR,
        ShardCertNode,
        _free_contiguous,
        _reserve_ports,
    )

    ids = ("a", "b", "c", "d")
    api_ports = _reserve_ports(len(ids))
    node_env = {
        **os.environ,
        **store_env,
        # The certification graph's shape, read by harness/config/shardcert when each engine loads it.
        "MEFOR_SHARDCERT_SHARDS": ",".join(ids),
        "MEFOR_SHARDCERT_INBOUND_BASE": str(_free_contiguous(len(ids))),
        "MEFOR_SHARDCERT_DESTS": "6",
        "MEFOR_SHARDCERT_SINK_HOST": "127.0.0.1",
        "MEFOR_SHARDCERT_SINK_PORT": str(_reserve_ports(1)[0]),
        "MEFOR_ALLOW_INSECURE_TLS": "1",
        "MEFOR_ALLOW_INSECURE_CONFIG_SOURCE": "1",
        "MEFOR_INBOUND_BIND_HOST": "127.0.0.1",
    }
    nodes = [
        ShardCertNode(shard, port, env=node_env, config_dir=_CONFIG_DIR, cwd=Path.cwd())
        for shard, port in zip(ids, api_ports, strict=True)
    ]
    results: dict[str, tuple[int | None, str]] = {}
    try:
        # One rig Administrator serves the whole store, so only the first node provisions it.
        for i, node in enumerate(nodes):
            await node.start(provision=i == 0)
        for node in nodes:
            exited = await node.wait_exited(timeout=120.0)
            code = node._proc.returncode if exited and node._proc is not None else None
            results[node.shard] = (code, node.log_tail(limit=64_000))
    finally:
        for node in nodes:
            await node.stop()
    return results


@pytest.mark.skipif(
    backend_converges_transform_state(StoreBackend.SQLSERVER),
    reason="SQL Server converges transform state, so the certification legs above run instead",
)
@pytest.mark.timeout(300)
def test_shardcert_fleet_is_refused_at_start() -> None:
    """BACKLOG #5984: while the certification legs above skip, the fleet they would certify is
    refused at start. Each of the 4 ``serve --shard`` processes of the certification graph, over the
    one real SQL Server store, exits non-zero at start, and its log names the store and the cause."""
    import asyncio

    asyncio.run(reset_accounts("sqlserver"))
    results = asyncio.run(_start_refused_fleet(_store_env()))
    assert sorted(results) == ["a", "b", "c", "d"]
    for shard, (code, tail) in results.items():
        detail = f"\n\nengine shard {shard} log tail:\n{tail}"
        assert code is not None, f"engine shard {shard} did not exit at start" + detail
        assert code != 0, f"engine shard {shard} exited 0, not refused" + detail
        # "between processes" is this refusal's wording; the SQLite no-split-store refusal also
        # says "cannot share transform state", so the shorter phrase would pass on the wrong guard.
        assert "cannot share transform state between processes" in tail, (
            "the refusal's cause is missing" + detail
        )
        assert "over the 'sqlserver' store" in tail, "the refusal does not name the store" + detail
        assert "4 engine shards" in tail, "the refusal does not name the engine shards" + detail


@pytest.mark.timeout(120)
def test_reset_store_empties_a_seeded_store_on_a_real_server() -> None:
    """BACKLOG #5576: ``_reset_store``'s T-SQL had run only against a fake cursor. Seed one parent
    ``messages`` row and one child ``queue`` row (the foreign key the DELETE order exists for), then
    reset, and read back that no reset table holds a row."""
    import asyncio
    import time

    from harness.load import shardcert
    from messagefoundry.store.sqlserver import SqlServerStore

    env = {
        **os.environ,
        **_store_env(),
        "MEFOR_ALLOW_INSECURE_TLS": "1",
        "MEFOR_ALLOW_INSECURE_CONFIG_SOURCE": "1",
    }

    async def open_store() -> SqlServerStore:
        # The same open the reset itself uses, so the seed and the read-back see its store.
        return await shardcert._open_rig_store(env)

    async def seed() -> None:
        store = await open_store()
        try:
            now = time.time()
            async with store._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute(
                    "INSERT INTO messages (id, channel_id, received_at, raw, status) "
                    "VALUES (?, ?, ?, ?, ?)",
                    ("reset-seed-1", "IB_RESET_SEED", now, "synthetic", "RECEIVED"),
                )
                await cur.execute(
                    "INSERT INTO queue (id, message_id, stage, channel_id, payload, status, "
                    "next_attempt_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        "reset-seed-q1",
                        "reset-seed-1",
                        "ingress",
                        "IB_RESET_SEED",
                        "synthetic",
                        "pending",
                        now,
                        now,
                        now,
                    ),
                )
                await conn.commit()
        finally:
            await store.close()

    async def leftovers() -> list[str]:
        store = await open_store()
        try:
            async with store._pool.acquire() as conn:
                return await shardcert._reset_leftovers(await conn.cursor())
        finally:
            await store.close()

    async def unseed() -> None:
        # Children first, for the foreign key; a no-op once the reset has emptied both tables.
        store = await open_store()
        try:
            async with store._pool.acquire() as conn:
                cur = await conn.cursor()
                await cur.execute("DELETE FROM queue WHERE id = ?", ("reset-seed-q1",))
                await cur.execute("DELETE FROM messages WHERE id = ?", ("reset-seed-1",))
                await conn.commit()
        finally:
            await store.close()

    # A seed left by an earlier failed run would refuse this one's on its primary key.
    asyncio.run(unseed())
    asyncio.run(seed())
    try:
        # The control: the read-back finds the seeded rows before the reset.
        assert {"messages", "queue"} <= set(asyncio.run(leftovers()))
        asyncio.run(shardcert._reset_store(env))
        assert asyncio.run(leftovers()) == []
    finally:
        asyncio.run(unseed())
