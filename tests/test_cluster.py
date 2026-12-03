# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Cluster coordination seam (Track B Step 3) — the always-run unit tests (no DB needed).

These prove the **no-op safety layer**: the :class:`NullCoordinator` default makes every gate True
and start()/stop() inert, the engine + runner accept and hold a coordinator without calling its
gates, and :func:`build_coordinator` returns the null coordinator for a disabled/non-Postgres store —
so single-node operation (SQLite and single-node Postgres) is byte-identical to before this seam.

The DbCoordinator behaviour against a real Postgres lives in the gated tests/test_postgres_store.py.
"""

from __future__ import annotations

import asyncio
import re
import textwrap
import time
from collections.abc import Awaitable, Callable
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

import pytest

from messagefoundry.config.fingerprint import (
    FINGERPRINT_SCHEME,
    config_fingerprint,
    shared_digest_of,
    shared_digest_text,
)
from messagefoundry.config.settings import ClusterSettings, EgressSettings, ReferenceSettings
from messagefoundry.config.wiring import FileRef, ReferenceSpec, Registry, WiringError, load_config
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.cluster import (
    ClusterCoordinator,
    ClusterMember,
    DbCoordinator,
    NullCoordinator,
    StepdownOutcome,
    build_coordinator,
    default_node_id,
    has_promotable_sibling,
    heartbeat_is_fresh,
    members_from_node_rows,
    stamped_config_digest,
)
from messagefoundry.pipeline.config_convergence import ConfigConvergenceRunner
from messagefoundry.pipeline.engine import Engine, ReloadOutcome
from messagefoundry.pipeline.reference_sync import ReferenceSyncRunner
from messagefoundry.pipeline.state_convergence import StateConvergenceRunner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStatus, MessageStore, Stage
from messagefoundry.transports.base import InboundHandler, SourceConnector
from tests._pool_lend import LendsItself

# host:pid:hex8 — the shared identity shape (== PostgresStore._owner).
_NODE_ID_RE = re.compile(r"^.+:\d+:[0-9a-f]{8}$")


class _NotLeaderCoordinator:
    """A tiny clustered stand-in whose gates report NOT leader / NOT owning — used to prove the engine
    and the runner merely accept + hold the coordinator, and (Step 6) that a follower converges without
    materializing from source. ``is_clustered`` is True (a real multi-node stand-in) but the config
    version token is inert here (0 / no-op bump) — the live token is exercised in the gated PG suite."""

    def __init__(self) -> None:
        self.node_id = "test-node"

    async def start(self) -> None:
        return None

    async def stop(self) -> None:
        return None

    def is_leader(self) -> bool:
        return False

    def current_epoch(self) -> int | None:
        # A non-leader stand-in holds no fencing epoch (H1). Present so this stand-in still structurally
        # satisfies the ClusterCoordinator protocol.
        return None

    def lease_key(self) -> str | None:
        return None

    def reclaims_inflight(self) -> bool:
        return False

    def is_clustered(self) -> bool:
        return True

    async def config_version(self) -> int:
        return 0

    def config_version_cached(self) -> int:
        return 0

    def config_digest_cached(self, version: int) -> str | None:
        return None

    async def bump_config_version(self, *, digest: str | None) -> int:
        return 0

    async def cluster_members(self) -> list[ClusterMember]:
        # A clustered follower stand-in: report itself as a non-leader member (Step 7). The live
        # membership read against Postgres is exercised in the gated PG suite.
        return [
            ClusterMember(
                node_id=self.node_id,
                host=None,
                pid=None,
                started_at=None,
                last_seen=None,
                status="active",
                is_leader=False,
            )
        ]

    async def leadership_lease(self) -> tuple[str | None, float | None]:
        # A follower stand-in: it holds no lease (Workstream A5). The live lease read is in the gated PG
        # suite. Present so this stand-in still structurally satisfies the ClusterCoordinator protocol.
        return (None, None)

    async def step_down_leadership(
        self, *, sibling_acquire_delay_seconds: float
    ) -> StepdownOutcome:
        # A follower holds no leadership to release (ADR 0056 slice 1), so the honest answer is the
        # same one NullCoordinator gives. Present so this stand-in still structurally satisfies the
        # ClusterCoordinator protocol.
        return StepdownOutcome(was_leader=False, released_at=None, lease_released=False)

    def may_own_lease_row(self) -> bool:
        # A follower that never held the lease owns no row (BACKLOG #1988). Present so this stand-in
        # still structurally satisfies the ClusterCoordinator protocol.
        return False


# --- NullCoordinator (the byte-identical default) ---------------------------


def test_default_node_id_shape() -> None:
    assert _NODE_ID_RE.match(default_node_id())


async def test_null_coordinator_gates_always_true() -> None:
    coord = NullCoordinator()
    assert _NODE_ID_RE.match(coord.node_id)
    assert coord.is_leader() is True


async def test_null_coordinator_cluster_members_is_single_self_leader() -> None:
    # Track B Step 7: single-node synthesizes exactly one self-member, always leader, no DB. started_at/
    # last_seen are None (no heartbeat), so /cluster/nodes is byte-identical in shape to a real cluster.
    coord = NullCoordinator(node_id="solo")
    members = await coord.cluster_members()
    assert len(members) == 1
    m = members[0]
    assert isinstance(m, ClusterMember)
    assert m.node_id == "solo"
    assert m.is_leader is True
    assert m.status == "active"
    assert m.started_at is None and m.last_seen is None


# --- BACKLOG #1509: the freshness rule and the promotable-sibling check -------


def test_heartbeat_is_fresh_is_inclusive_at_the_timeout() -> None:
    # The one freshness rule both DB coordinators share. The boundary is inclusive, as the inline
    # expression it replaced was, and a row with no heartbeat is never fresh.
    assert heartbeat_is_fresh(100.0, 130.0, 30.0) is True
    assert heartbeat_is_fresh(100.0, 130.001, 30.0) is False
    assert heartbeat_is_fresh(None, 130.0, 30.0) is False


def _sibling(
    node_id: str, *, status: str = "active", promotable: bool = True, fresh: bool = True
) -> ClusterMember:
    return ClusterMember(
        node_id=node_id,
        host=None,
        pid=None,
        started_at=None,
        last_seen=None,
        status=status,
        is_leader=False,
        promotable=promotable,
        fresh=fresh,
    )


@pytest.mark.parametrize(
    ("sibling", "counts"),
    [
        (_sibling("b"), True),  # the positive control: live, promotable and active
        (_sibling("b", promotable=False), False),  # ADR 0096: may never lead
        (_sibling("b", fresh=False), False),  # no heartbeat inside node_timeout_seconds
        (_sibling("b", status="left"), False),  # a clean-shutdown tombstone, still briefly fresh
    ],
)
def test_has_promotable_sibling_needs_all_three(sibling: ClusterMember, counts: bool) -> None:
    assert has_promotable_sibling([_sibling("a"), sibling], "a") is counts


def test_has_promotable_sibling_never_counts_the_node_itself() -> None:
    # The #1509 defect in one line: a lone clustered node is live, promotable and active, and it still
    # must not count as its own successor.
    assert has_promotable_sibling([_sibling("a")], "a") is False
    assert has_promotable_sibling([], "a") is False


def test_a_member_nobody_marked_fresh_does_not_count() -> None:
    # Fail closed. A coordinator that never publishes freshness makes the stepdown refuse, rather than
    # count a node whose heartbeat it did not check.
    m = ClusterMember(
        node_id="b",
        host=None,
        pid=None,
        started_at=None,
        last_seen=None,
        status="active",
        is_leader=False,
    )
    assert m.fresh is False
    assert has_promotable_sibling([m], "a") is False


def _nodes_row(node_id: str, last_seen: float, *, is_leader: bool = False) -> dict[str, object]:
    return {
        "node_id": node_id,
        "host": "h",
        "pid": 1,
        "started_at": 1.0,
        "last_seen": last_seen,
        "status": "active",
        "is_leader": is_leader,
        "acquire_delay_seconds": 0.0,
        "promotable": True,
    }


def test_members_from_node_rows_derives_the_leader_and_fresh_from_one_verdict() -> None:
    # Both DB coordinators build their members here, so this is the one place the leader pick and the
    # published flag could disagree. "crashed" still carries its leader flag, which is exactly the row
    # a second freshness rule could get wrong: it must be neither the derived leader nor a fresh member.
    rows = [
        _nodes_row("crashed", 1.0, is_leader=True),
        _nodes_row("leader", 999.0, is_leader=True),
        _nodes_row("standby", 998.0),
    ]
    members = {m.node_id: m for m in members_from_node_rows(rows, 1000.0, 30.0)}
    assert {n: m.fresh for n, m in members.items()} == {
        "crashed": False,
        "leader": True,
        "standby": True,
    }
    assert [n for n, m in members.items() if m.is_leader] == ["leader"]
    assert has_promotable_sibling(list(members.values()), "leader") is True


_Rows = list[dict[str, object]]


async def _members_via_helper(rows: _Rows) -> list[ClusterMember]:
    return members_from_node_rows(rows, time.time(), 30.0)


async def _members_via_db_coordinator(rows: _Rows) -> list[ClusterMember]:
    class _Pool(LendsItself):
        async def fetch(self, sql: str, *args: object) -> _Rows:
            assert "FROM nodes" in sql
            return rows

    return await DbCoordinator(_Pool(), "reader", node_timeout_seconds=30.0).cluster_members()


async def _members_via_sqlserver_coordinator(rows: _Rows) -> list[ClusterMember]:
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    class _Store:
        async def _fetchall(self, sql: str, params: object = None) -> _Rows:
            assert "FROM nodes" in sql
            return rows

    coord = SqlServerCoordinator(_Store(), "reader", node_timeout_seconds=30.0)
    return await coord.cluster_members()


@pytest.mark.parametrize(
    "read",
    [_members_via_helper, _members_via_db_coordinator, _members_via_sqlserver_coordinator],
    ids=["members_from_node_rows", "DbCoordinator", "SqlServerCoordinator"],
)
async def test_no_leader_is_derived_when_every_leader_flag_is_stale(
    read: Callable[[_Rows], Awaitable[list[ClusterMember]]],
) -> None:
    # The freshness conjunct in the leader pick decides only when EVERY flagged row is stale (BACKLOG
    # #1524). A fresh flagged row outranks a stale one on last_seen whatever the rule says, so the
    # fixture above passes with the conjunct deleted. Each coordinator is run as well as the helper,
    # because a coordinator that derives members on its own is a second copy of the conjunct.
    now = time.time()
    rows = [_nodes_row("crashed", now - 3600.0, is_leader=True), _nodes_row("standby", now)]
    members = await read(rows)
    assert {m.node_id: m.fresh for m in members} == {"crashed": False, "standby": True}
    assert [m.node_id for m in members if m.is_leader] == []
    # The positive control: the same path names a fresh flagged row, so the empty pick above is the
    # rule deciding, not a reader that never names anyone.
    live = [*rows, _nodes_row("leader", now, is_leader=True)]
    assert [m.node_id for m in await read(live) if m.is_leader] == ["leader"]


def test_null_coordinator_does_not_reclaim_inflight() -> None:
    # Single-node: the engine keeps the unconditional startup reset (immediate self-recovery), so the
    # null coordinator reports it does NOT own the periodic reclaim sweep. (Track B Step 4.)
    assert NullCoordinator().reclaims_inflight() is False


def test_db_coordinator_reclaims_inflight() -> None:
    # Clustered: the leader's periodic reclaim sweep recovers crashed nodes' rows, so the engine must
    # SKIP the unconditional startup reset. Construction-only (no pool touched). (Track B Step 4.)
    assert DbCoordinator(None, "n").reclaims_inflight() is True


async def test_null_coordinator_leadership_lease_is_self_no_expiry() -> None:
    # Workstream A5: single-node is permanently leader with no lease row, so leadership_lease() reports
    # itself as the owner with no expiry — keeping /cluster/nodes byte-identical in shape to a cluster.
    owner, expires = await NullCoordinator(node_id="solo").leadership_lease()
    assert owner == "solo"
    assert expires is None


def test_db_coordinator_lease_key_namespaced_by_schema() -> None:
    # The leadership-lease key is a DISTINCT, schema-namespaced key (not the nodes-DDL key), so the
    # single leader_lease row is per-deployment and two schemas elect independently.
    assert DbCoordinator(None, "n")._lease_key == "public:mefor_cluster_leader"
    assert (
        DbCoordinator(None, "n", db_schema="tenant_a")._lease_key == "tenant_a:mefor_cluster_leader"
    )
    # ...and it differs from the nodes-DDL lock key.
    c = DbCoordinator(None, "n", db_schema="tenant_a")
    assert c._lease_key != c._lock_key


def test_db_coordinator_starts_not_leader() -> None:
    # is_leader() reads cached state; before any maintenance tick a freshly-built coordinator is NOT yet
    # leader (it becomes leader only after acquiring the leadership lease on its maintenance tick).
    assert DbCoordinator(None, "n").is_leader() is False


def test_null_coordinator_current_epoch_is_none() -> None:
    # H1: single-node is UNFENCED — there is no second writer to fence, so the store's epoch guard stays
    # disabled. current_epoch() is None (not 0) and there is no lease row to validate against.
    coord = NullCoordinator()
    assert coord.current_epoch() is None
    assert coord.lease_key() is None


def test_db_coordinator_current_epoch_none_before_acquire() -> None:
    # H1: a freshly-built coordinator holds no epoch until it acquires the lease; lease_key() is the
    # schema-namespaced leader_lease row the store validates leader_epoch against.
    c = DbCoordinator(None, "n", db_schema="tenant_a")
    assert c.current_epoch() is None
    assert c.lease_key() == "tenant_a:mefor_cluster_leader"


def test_db_coordinator_logs_cluster_enabled_once(monkeypatch, caplog) -> None:
    # Track B Step 7: the active-passive HA feature set is COMPLETE, so the one-time cluster-enabled
    # banner is now an INFO (not a WARNING) that states the feature set is built and summarizes the
    # operational assumptions operators must honor. Lock that it: (1) fires exactly once at INFO level,
    # (2) NO LONGER calls the cluster feature "experimental", (3) still credits Steps 4/4b/6/6b AND now
    # Step 7, and (4) names the NTP / identical-config / coordinated-restart assumptions + points at the
    # docs. A regression that reverts it to the old experimental WARNING, drops a step, or drops the
    # assumptions is caught. The banner is process-global one-time, so reset the guard for a fresh emit.
    import logging

    import messagefoundry.pipeline.cluster as cluster_mod

    monkeypatch.setattr(cluster_mod, "_logged_cluster_enabled", False)
    coord = DbCoordinator(None, "n")  # pool is never touched by _log_cluster_enabled_once
    with caplog.at_level(logging.INFO, logger=cluster_mod.log.name):
        coord._log_cluster_enabled_once()
        coord._log_cluster_enabled_once()  # second call is a no-op (one-time guard)
    enabled = [r for r in caplog.records if "[cluster].enabled" in r.getMessage()]
    assert len(enabled) == 1
    assert enabled[0].levelno == logging.INFO  # INFO now, not WARNING
    msg = enabled[0].getMessage()
    # The cluster feature is no longer called experimental anywhere in the banner.
    assert "experimental" not in msg.lower()
    # Still credits the full built active-passive HA feature set, including the Step-7 observability API.
    assert "active-passive" in msg.lower()
    assert "Step 4b" in msg and "poll-source" in msg.lower()
    assert "Step 6" in msg and "convergence" in msg.lower()
    assert "Step 6b" in msg and "Step 7" in msg
    assert "/cluster/status" in msg and "/cluster/nodes" in msg
    # Names the operational assumptions + points at the operator doc.
    assert "NTP" in msg
    assert "identical" in msg.lower() and "coordinated" in msg.lower()
    assert "docs/CLUSTERING.md" in msg


async def test_null_coordinator_start_stop_are_idempotent_noops() -> None:
    coord = NullCoordinator()
    # Safe to call twice in either order — no DB, no task, nothing to tear down.
    await coord.start()
    await coord.start()
    await coord.stop()
    await coord.stop()
    assert coord.is_leader() is True


def test_null_coordinator_accepts_node_id_override() -> None:
    assert NullCoordinator(node_id="pinned").node_id == "pinned"


def test_null_coordinator_satisfies_protocol() -> None:
    # runtime_checkable Protocol: the null + the fake both structurally match the contract.
    assert isinstance(NullCoordinator(), ClusterCoordinator)
    assert isinstance(_NotLeaderCoordinator(), ClusterCoordinator)


def test_null_coordinator_owns_no_lease_row() -> None:
    # Single-node has no lease row, so a stepdown would drain nothing (BACKLOG #1988), even though
    # its gate always reads True. GET /cluster/status publishes this as owns_lease_row=false.
    coord = NullCoordinator()
    assert coord.is_leader() is True
    assert coord.may_own_lease_row() is False


# --- the seam: Engine + RegistryRunner accept + hold a coordinator ----------


async def test_engine_create_defaults_to_null_coordinator(tmp_path: Path) -> None:
    """A SQLite-backed Engine (the convenience path) ends up with a NullCoordinator, documenting the
    byte-identical single-node default."""
    eng = await Engine.create(
        tmp_path / "cluster.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        assert isinstance(eng._coordinator, NullCoordinator)
        assert eng._coordinator.is_leader() is True
    finally:
        await eng.store.close()


async def test_engine_holds_passed_coordinator(tmp_path: Path) -> None:
    fake = _NotLeaderCoordinator()
    eng = await Engine.create(
        tmp_path / "cluster2.db",
        poll_interval=0.02,
        coordinator=fake,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        # The engine holds exactly the object passed (it does not wrap or replace it), and a False
        # gate is accepted without error — no gate call site exists in the engine logic yet.
        assert eng._coordinator is fake
    finally:
        await eng.store.close()


def test_runner_holds_passed_coordinator() -> None:
    fake = _NotLeaderCoordinator()
    runner = RegistryRunner(
        Registry(),
        store=_NullStore(),  # type: ignore[arg-type]
        coordinator=fake,
        egress=EgressSettings(deny_by_default=False),
    )
    assert runner._coordinator is fake
    assert runner.coordinator is fake  # exposed for Steps 4/5


def test_runner_defaults_to_null_coordinator() -> None:
    runner = RegistryRunner(
        Registry(),
        store=_NullStore(),  # type: ignore[arg-type]
        egress=EgressSettings(deny_by_default=False),
    )
    assert isinstance(runner.coordinator, NullCoordinator)


async def test_engine_add_registry_threads_coordinator_into_runner(tmp_path: Path) -> None:
    fake = _NotLeaderCoordinator()
    eng = await Engine.create(
        tmp_path / "cluster3.db",
        poll_interval=0.02,
        coordinator=fake,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        runner = eng.add_registry(Registry())
        assert runner.coordinator is fake  # the engine threads its coordinator into the runner
    finally:
        await eng.store.close()


# --- build_coordinator factory ----------------------------------------------


def test_build_coordinator_none_settings_returns_null() -> None:
    assert isinstance(build_coordinator(_NullStore(), None), NullCoordinator)


def test_build_coordinator_disabled_returns_null() -> None:
    coord = build_coordinator(_NullStore(), ClusterSettings(enabled=False))
    assert isinstance(coord, NullCoordinator)


def test_build_coordinator_enabled_but_non_postgres_store_returns_null() -> None:
    # Defensive: enabled is gated to backend=postgres by ServiceSettings, but a store without a
    # `_pool` (SQLite) still falls back to the safe single-node null coordinator rather than crashing.
    coord = build_coordinator(_NullStore(), ClusterSettings(enabled=True))
    assert isinstance(coord, NullCoordinator)


async def test_build_coordinator_sqlite_store_returns_null(tmp_path: Path) -> None:
    store = await MessageStore.open(tmp_path / "factory.db")
    try:
        coord = build_coordinator(store, ClusterSettings(enabled=True))
        assert isinstance(coord, NullCoordinator)  # SQLite has no _pool → null
    finally:
        await store.close()


# --- DbCoordinator construction (DB-free; the live behaviour is in the gated PG tests) ------


def test_db_coordinator_lock_key_namespaced_by_schema() -> None:
    """The nodes-DDL advisory lock key is schema-namespaced (matching PostgresStore._lock_key), so two
    deployments sharing one database via different schemas don't contend. No DB needed — the key is
    computed at construction (the pool is never touched)."""
    assert DbCoordinator(None, "n")._lock_key == "public:mefor_cluster_nodes"
    assert (
        DbCoordinator(None, "n", db_schema="tenant_a")._lock_key == "tenant_a:mefor_cluster_nodes"
    )


class _PoolStore:
    """A store stand-in that LOOKS Postgres-backed (has ``_pool``) and carries a ``_settings`` with a
    ``db_schema``, so build_coordinator threads the schema through to the DbCoordinator's lock key."""

    class _Settings:
        db_schema = "tenant_a"

    def __init__(self) -> None:
        self._pool = object()  # non-None → build_coordinator treats it as Postgres
        self._owner = "host:1:abcd1234"
        self._settings = self._Settings()


def test_build_coordinator_threads_store_schema_into_lock_key() -> None:
    coord = build_coordinator(_PoolStore(), ClusterSettings(enabled=True))
    assert isinstance(coord, DbCoordinator)
    assert coord.node_id == "host:1:abcd1234"  # reuses store._owner
    assert coord._lock_key == "tenant_a:mefor_cluster_nodes"  # store schema threaded through
    assert coord.lease_key() == "tenant_a:mefor_cluster_leader"  # ...into the lease key too


def test_build_coordinator_threads_leader_preference_knobs() -> None:
    # ADR 0096: the acquire_delay_seconds handicap + promotable flag reach the DbCoordinator.
    coord = build_coordinator(
        _PoolStore(), ClusterSettings(enabled=True, acquire_delay_seconds=5.0, promotable=False)
    )
    assert isinstance(coord, DbCoordinator)
    assert coord._acquire_delay == 5.0
    assert coord._promotable is False


def test_build_coordinator_leader_preference_defaults() -> None:
    # Default enabled cluster → no handicap, promotable (byte-identical to before the knobs existed).
    coord = build_coordinator(_PoolStore(), ClusterSettings(enabled=True))
    assert isinstance(coord, DbCoordinator)
    assert coord._acquire_delay == 0.0
    assert coord._promotable is True


# --- Step 4b: the runner threads coordinator.is_leader into each source ------


class _SpySource(SourceConnector):
    """A source that records the leader_gate the runner passed to start(), so a test can prove the
    runner threads the coordinator's is_leader predicate through (not the coordinator object)."""

    polls_shared_resource = True
    last_gate: Callable[[], bool] | None = None

    def __init__(self) -> None:
        type(self).last_gate = None

    async def start(
        self, handler: InboundHandler, *, leader_gate: Callable[[], bool] | None = None
    ) -> None:
        type(self).last_gate = leader_gate

    async def stop(self) -> None:
        return None


class _ListenSpySource(_SpySource):
    """Like :class:`_SpySource` but a LISTEN source (its own per-node endpoint) — so the runner must
    NOT emit the 'intake is leader-gated' start-time notice for it."""

    polls_shared_resource = False


async def test_runner_threads_coordinator_is_leader_into_source(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The runner must pass coordinator.is_leader (a cheap sync bound method = Callable[[], bool]) to
    # source.start — NOT the coordinator object — so transports/ stays free of any pipeline import.
    # Under active-passive (Workstream A1) the graph (and thus the source) starts only on the LEADER, so
    # drive a clustered LEADER coordinator: the engine brings the graph up and the runner threads the
    # predicate, which on the leader reports True.
    fake = _LeaderCoordinator()
    monkeypatch.setattr(wiring_runner, "build_source", lambda cfg, *, egress: _SpySource())

    cfgdir = tmp_path / "cfg"
    cfgdir.mkdir()
    inbox = tmp_path / "in"
    inbox.mkdir()
    (cfgdir / "c.py").write_text(
        textwrap.dedent(
            f"""
            from messagefoundry import inbound, outbound, router, handler, Send, File
            inbound("in", File(directory={str(inbox)!r}, pattern="*.hl7", poll_seconds=0.05),
                    router="r")
            outbound("out", File(directory={str(tmp_path / "out")!r}, filename="x.hl7"))

            @router("r")
            def route(msg):
                return ["h"]

            @handler("h")
            def handle(msg):
                return Send("out", msg)
            """
        ),
        encoding="utf-8",
    )
    eng = await Engine.create(
        tmp_path / "thread.db",
        poll_interval=0.05,
        coordinator=fake,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        # The spy captured the exact bound method the coordinator exposes — calling it reflects this
        # leader's gate (True), proving the live predicate (not the object) was threaded through.
        assert _SpySource.last_gate == fake.is_leader
        assert _SpySource.last_gate is not None and _SpySource.last_gate() is True
    finally:
        await eng.stop()


async def test_runner_logs_leader_gated_only_for_poll_sources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # The operator-facing 'intake is leader-gated' start-time INFO line is the signal an operator
    # relies on to know only the leader polls this resource. It must fire for a POLL source
    # (polls_shared_resource True) and NOT for a LISTEN source — so a silent drop or an inverted
    # polls_shared_resource guard in the runner is caught. Under active-passive (Workstream A1) the
    # graph only starts on the LEADER, so drive a clustered LEADER coordinator (the runner emits the
    # line when it starts the poll source on the leader).
    import logging

    def _build(source_cls: type[_SpySource]) -> str:
        monkeypatch.setattr(wiring_runner, "build_source", lambda cfg, *, egress: source_cls())
        cfgdir = tmp_path / source_cls.__name__
        cfgdir.mkdir()
        inbox = tmp_path / f"in-{source_cls.__name__}"
        inbox.mkdir()
        (cfgdir / "c.py").write_text(
            textwrap.dedent(
                f"""
                from messagefoundry import inbound, outbound, router, handler, Send, File
                inbound("in", File(directory={str(inbox)!r}, pattern="*.hl7", poll_seconds=0.05),
                        router="r")
                outbound("out", File(directory={str(tmp_path / "out")!r}, filename="x.hl7"))

                @router("r")
                def route(msg):
                    return ["h"]

                @handler("h")
                def handle(msg):
                    return Send("out", msg)
                """
            ),
            encoding="utf-8",
        )
        return str(cfgdir)

    async def _run(source_cls: type[_SpySource]) -> list[str]:
        cfgdir = _build(source_cls)
        eng = await Engine.create(
            tmp_path / f"{source_cls.__name__}.db",
            poll_interval=0.05,
            coordinator=fake,
            egress_settings=EgressSettings(deny_by_default=False),
        )
        eng.add_registry(load_config(Path(cfgdir)))
        caplog.clear()
        with caplog.at_level(logging.INFO, logger=wiring_runner.log.name):
            await eng.start()
            try:
                return [r.getMessage() for r in caplog.records if "leader-gated" in r.getMessage()]
            finally:
                await eng.stop()

    fake = _LeaderCoordinator()
    poll_msgs = await _run(_SpySource)  # polls_shared_resource True → logged
    assert any("intake is leader-gated" in m for m in poll_msgs)
    listen_msgs = await _run(_ListenSpySource)  # listen source → NOT logged
    assert listen_msgs == []


async def test_follower_file_source_does_not_ingest(tmp_path: Path) -> None:
    # End-to-end: a real FileSource on a node whose coordinator reports NOT leader must leave a
    # dropped file untouched. Under active-passive (Workstream A1) a follower does not run the graph at
    # all, so the source is never even started (an even stronger guarantee than Step 4b's poll-skip).
    # Single-node (the null coordinator, is_leader True) ingests it — covered by test_wiring_serve; here
    # we prove the follower side stays idle.
    fake = _NotLeaderCoordinator()
    cfgdir = tmp_path / "cfg"
    cfgdir.mkdir()
    inbox = tmp_path / "in"
    inbox.mkdir()
    (cfgdir / "c.py").write_text(
        textwrap.dedent(
            f"""
            from messagefoundry import inbound, outbound, router, handler, Send, File
            inbound("in", File(directory={str(inbox)!r}, pattern="*.hl7", poll_seconds=0.02),
                    router="r")
            outbound("out", File(directory={str(tmp_path / "out")!r}, filename="{{MSH-10}}.hl7"))

            @router("r")
            def route(msg):
                return ["h"]

            @handler("h")
            def handle(msg):
                return Send("out", msg)
            """
        ),
        encoding="utf-8",
    )
    (inbox / "a.hl7").write_bytes(b"MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M1|P|2.5.1\r")
    eng = await Engine.create(
        tmp_path / "follower.db",
        poll_interval=0.02,
        coordinator=fake,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        await asyncio.sleep(0.15)  # several poll intervals — a follower scans none of them
        assert (inbox / "a.hl7").exists()  # left untouched (not read, not moved)
        assert not (inbox / ".processed" / "a.hl7").exists()
    finally:
        await eng.stop()


# --- the FIFO workers claim each lane without an owner kwarg (active-active excised) ----


class _FifoClaimSpyStore:
    """A store stand-in whose ``claim_next_fifo`` records the args it was called with, then stops the
    worker loop and returns ``None``. Lets a test prove each FIFO worker still claims its lane after the
    active-active ``owner`` kwarg was removed (no owner threading remains)."""

    supports_ingest_stage = True

    def __init__(self, stop: asyncio.Event) -> None:
        self._stop = stop
        self.calls: list[tuple[str, str]] = []

    async def claim_next_fifo(
        self,
        name: str,
        now: float | None = None,
        *,
        stage: str = "outbound",
        held_out: list[tuple[str, float]] | None = None,
    ) -> None:
        self.calls.append((name, stage))
        self._stop.set()  # one claim then break the worker loop
        return None


async def _run_one_claim(coordinator: ClusterCoordinator, worker: str) -> list[tuple[str, str]]:
    """Drive a single FIFO worker through exactly one claim against the spy store and return the
    recorded (name, stage) calls."""
    from messagefoundry.pipeline.wiring_runner import RegistryRunner

    # poll_interval=0 so the post-claim _wait_for_work returns instantly (the spy already set _stop, so
    # the loop exits on the next guard) — keeps the test fast and deterministic.
    runner = RegistryRunner(
        Registry(),
        store=_NullStore(),  # type: ignore[arg-type]  # the runner only holds the reference here
        coordinator=coordinator,
        poll_interval=0.0,
        egress=EgressSettings(deny_by_default=False),
    )
    spy = _FifoClaimSpyStore(runner._stop)
    runner.store = spy  # type: ignore[assignment]
    await getattr(runner, worker)("LANE")
    return spy.calls


async def test_fifo_workers_claim_lane_single_node() -> None:
    # NullCoordinator (single node): each FIFO worker claims its lane by name + stage with no owner
    # kwarg (active-active lane ownership was excised).
    expected = {
        "_delivery_worker": ("LANE", "outbound"),
        "_router_worker": ("LANE", "ingress"),
        "_transform_worker": ("LANE", "routed"),
    }
    for worker, call in expected.items():
        calls = await _run_one_claim(NullCoordinator(), worker)
        assert calls == [call]


async def test_fifo_workers_claim_lane_when_clustered() -> None:
    # A clustered (active-passive) coordinator: the workers still claim their lane the same way — there
    # is no per-node owner threading anymore (the graph runs on the leader only).
    fake = _NotLeaderCoordinator()
    for worker in ("_delivery_worker", "_router_worker", "_transform_worker"):
        calls = await _run_one_claim(fake, worker)
        assert len(calls) == 1


class _NullStore:
    """A do-nothing stand-in for the store the RegistryRunner holds — the runner only stores the
    reference at construction (the gate-threading we exercise here never touches it). Crucially it
    has NO ``_pool``, so build_coordinator treats it as non-Postgres."""


# --- Step 6: NullCoordinator config-token + convergence are no-ops (byte-identical single-node) ----


def test_null_coordinator_is_not_clustered() -> None:
    # Single-node: NOT a cluster → the engine spawns no config-convergence loop and an operator reload
    # never bumps a shared version token. Byte-identical to before Step 6.
    assert NullCoordinator().is_clustered() is False


async def test_null_coordinator_config_version_is_zero_and_bump_noop() -> None:
    coord = NullCoordinator()
    assert await coord.config_version() == 0
    assert coord.config_version_cached() == 0
    # no-op, still 0 (nothing to coordinate), and no digest is kept beside it (vault BACKLOG #3109)
    assert await coord.bump_config_version(digest="d") == 0
    assert coord.config_version_cached() == 0
    assert coord.config_digest_cached(0) is None


def test_db_coordinator_is_clustered() -> None:
    # Clustered: the engine spawns the config-convergence loop and an operator reload bumps the token.
    # Construction-only (no pool touched).
    assert DbCoordinator(None, "n").is_clustered() is True


def test_db_coordinator_config_version_cached_reads_attribute() -> None:
    # config_version_cached() is a cheap sync read of the value the maintenance loop refreshes (and that
    # bump_config_version updates immediately). Construction-only: drive the attribute directly (the
    # live DB read/bump is in the gated PG suite).
    coord = DbCoordinator(None, "n")
    assert coord.config_version_cached() == 0  # 0 until the first read/refresh
    coord._config_version = 7
    assert coord.config_version_cached() == 7


async def test_sqlite_converge_reference_cache_is_noop(tmp_path: Path) -> None:
    # SQLite is single-node (sole writer), so converge_reference_cache() is a no-op returning []: a
    # write keeps the cache current, and a converge after it refreshes nothing.
    store = await MessageStore.open(tmp_path / "conv.db")
    try:
        assert await store.converge_reference_cache() == []
        await store.write_reference_snapshot(name="codes", version="v1", rows={"A": "1"})
        assert store.reference_view()["codes"] == {"A": "1"}
        assert await store.converge_reference_cache() == []  # still a no-op, cache already current
    finally:
        await store.close()


async def test_sqlite_converge_state_cache_is_noop(tmp_path: Path) -> None:
    # Track B Step 6b: SQLite is single-node (sole writer), so converge_state_cache() is a no-op returning
    # [] and enable_state_convergence() is a harmless no-op (no cross-node convergence on this backend).
    store = await MessageStore.open(tmp_path / "state-conv.db")
    try:
        store.enable_state_convergence()  # harmless no-op: returns, raises nothing
        assert await store.converge_state_cache() == []
        # A write still keeps the cache current the single-node way; converge stays a no-op.
        mid = await store.enqueue_ingress(channel_id="IB", raw="MSH|^~\\&|x\r", now=100.0)
        ingress = await store.claim_next_fifo("IB", now=110.0, stage=Stage.INGRESS.value)
        assert ingress is not None
        await store.route_handoff(
            ingress_id=ingress.id,
            message_id=mid,
            channel_id="IB",
            handlers=[("H1", "MSH|^~\\&|x\r")],
            disposition=MessageStatus.ROUTED,
            now=120.0,
        )
        routed = await store.claim_next_fifo("IB", now=130.0, stage=Stage.ROUTED.value)
        assert routed is not None
        await store.transform_handoff(
            routed_id=routed.id,
            message_id=mid,
            channel_id="IB",
            deliveries=[("OB1", "x")],
            state_ops=[("ns", "k", {"v": 1})],
            now=140.0,
        )
        assert store.state_view()[("ns", "k")] == {"v": 1}  # already current
        assert await store.converge_state_cache() == []  # still a no-op
    finally:
        await store.close()


# --- Step 6: ReferenceSyncRunner leader-gates materialize + always converges ----


class _LeaderCoordinator(NullCoordinator):
    """Leader by default (is_leader True) but is_clustered True — a clustered LEADER stand-in."""

    def is_clustered(self) -> bool:
        return True


class _CountingStore:
    """A store stand-in counting write_reference_snapshot vs converge_reference_cache calls, to prove a
    follower does NOT materialize from source but DOES converge, and a leader materializes as today."""

    def __init__(self) -> None:
        self.writes = 0
        self.converges = 0

    async def write_reference_snapshot(self, *, name: str, version: str, rows: object) -> None:
        self.writes += 1

    async def converge_reference_cache(self) -> list[str]:
        self.converges += 1
        return []

    async def record_audit(self, action: str, *, actor: str, detail: str) -> None:
        pass


def _file_spec(tmp_path: Path) -> ReferenceSpec:
    csv = tmp_path / "codes.csv"
    csv.write_text("key,value\nA,1\n", encoding="utf-8")
    return ReferenceSpec(name="codes", source=FileRef(path=str(csv)))


async def test_reference_runner_follower_converges_without_materializing(tmp_path: Path) -> None:
    # A follower (is_leader False): run_once must NOT materialize from source (no write) but MUST
    # converge the local cache from the shared snapshot the leader wrote.
    store = _CountingStore()
    runner = ReferenceSyncRunner(
        store,  # type: ignore[arg-type]
        lambda: [_file_spec(tmp_path)],
        ReferenceSettings(),
        coordinator=_NotLeaderCoordinator(),  # is_leader False
        egress=EgressSettings(deny_by_default=False),
    )
    result = await runner.run_once(force=True)
    assert store.writes == 0  # follower never re-reads the source
    assert store.converges == 1  # but always converges
    assert result.synced == 0


async def test_reference_runner_leader_materializes_and_converges(tmp_path: Path) -> None:
    # A leader (is_leader True): run_once materializes from source (write) AND converges (the converge
    # is a no-op on its own just-written snapshot, but the call still happens every pass).
    store = _CountingStore()
    runner = ReferenceSyncRunner(
        store,  # type: ignore[arg-type]
        lambda: [_file_spec(tmp_path)],
        ReferenceSettings(),
        coordinator=_LeaderCoordinator(),  # is_leader True, is_clustered True
        egress=EgressSettings(deny_by_default=False),
    )
    result = await runner.run_once(force=True)
    assert store.writes == 1  # leader re-reads the source and writes the shared snapshot
    assert store.converges == 1
    assert result.synced == 1


async def test_reference_runner_default_coordinator_materializes_as_today(tmp_path: Path) -> None:
    # No coordinator passed → NullCoordinator (is_leader True) → byte-identical single-node behaviour:
    # materialize from source every pass, converge a no-op.
    store = await MessageStore.open(tmp_path / "ref.db")
    try:
        runner = ReferenceSyncRunner(
            store,
            lambda: [_file_spec(tmp_path)],
            ReferenceSettings(),
            egress=EgressSettings(deny_by_default=False),
        )
        result = await runner.run_once(force=True)
        assert result.synced == 1
        assert store.reference_view()["codes"] == {"A": "1"}  # materialized exactly as before
    finally:
        await store.close()


# --- Step 6: ConfigConvergenceRunner reloads a follower when the version advances ----


class _FakeClusterToken:
    """A clustered coordinator whose cached config version is operator-driveable, to exercise the
    config-convergence loop without a real DB. ``is_clustered`` True; the cached version is set by
    tests to simulate an operator reload on a sibling node bumping the shared token."""

    def __init__(self) -> None:
        self.node_id = "fake"
        self._cached = 0

    def is_clustered(self) -> bool:
        return True

    def config_version_cached(self) -> int:
        return self._cached


async def test_config_convergence_reloads_when_version_advances() -> None:
    # A follower at applied=0 sees the shared version jump to 3 → it reloads ONCE and advances applied
    # to 3; a second pass with no further change does NOT reload (idempotent / no feedback loop).
    coord = _FakeClusterToken()
    applied = {"v": 0}
    reloads: list[int] = []

    async def fake_reload(version: int) -> None:
        reloads.append(version)

    runner = ConfigConvergenceRunner(
        coord,  # type: ignore[arg-type]
        applied_version=lambda: applied["v"],
        set_applied_version=lambda v: applied.__setitem__("v", v),
        reload=fake_reload,
        interval_seconds=10.0,
    )
    assert await runner.converge_once() is False  # version unchanged (0 == 0) → no reload
    coord._cached = 3  # a sibling operator reload bumped the shared token
    assert await runner.converge_once() is True  # behind → reload + advance applied to 3
    # The reload is told the version it converges on, for its audit row (vault BACKLOG #3109).
    assert reloads == [3] and applied["v"] == 3
    assert await runner.converge_once() is False  # caught up → no second reload
    assert reloads == [3]


async def test_config_convergence_initiator_does_not_re_reload() -> None:
    # The node that initiated the reload already advanced its applied version to the bumped value (the
    # engine does this right after bumping), so its own loop sees no change and does NOT re-reload.
    coord = _FakeClusterToken()
    coord._cached = 5  # this node just bumped to 5...
    applied = {"v": 5}  # ...and advanced its own applied version to match
    reloads: list[int] = []

    async def fake_reload(_version: int) -> None:
        reloads.append(1)

    runner = ConfigConvergenceRunner(
        coord,  # type: ignore[arg-type]
        applied_version=lambda: applied["v"],
        set_applied_version=lambda v: applied.__setitem__("v", v),
        reload=fake_reload,
        interval_seconds=10.0,
    )
    assert await runner.converge_once() is False  # 5 <= 5 → the initiator does not re-reload
    assert reloads == []


async def test_config_convergence_bad_reload_does_not_advance_or_kill_loop() -> None:
    # A bad local config during convergence: converge_once propagates (the loop isolates+logs it), and
    # the applied version is NOT advanced, so the next tick retries rather than silently skipping it.
    coord = _FakeClusterToken()
    coord._cached = 2
    applied = {"v": 0}

    async def bad_reload(_version: int) -> None:
        raise RuntimeError("bad local config")

    runner = ConfigConvergenceRunner(
        coord,  # type: ignore[arg-type]
        applied_version=lambda: applied["v"],
        set_applied_version=lambda v: applied.__setitem__("v", v),
        reload=bad_reload,
        interval_seconds=10.0,
    )
    with pytest.raises(RuntimeError, match="bad local config"):
        await runner.converge_once()
    assert applied["v"] == 0  # NOT advanced — a failed convergence retries next tick


async def test_engine_single_node_spawns_no_convergence_loop(tmp_path: Path) -> None:
    # Single-node (NullCoordinator, is_clustered False): the engine must NOT spawn the config-
    # convergence loop, so behaviour is byte-identical.
    eng = await Engine.create(
        tmp_path / "single.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        await eng.start()
        assert eng._config_convergence is None  # never spawned single-node
        assert eng._state_convergence is None  # Track B Step 6b: also never spawned single-node
    finally:
        await eng.stop()


async def test_engine_clustered_spawns_convergence_and_seeds_applied(tmp_path: Path) -> None:
    # Clustered (is_clustered True): the engine spawns the convergence loop and seeds the applied
    # version from the coordinator's current config_version, so a fresh node doesn't self-reload.
    class _SeededCoordinator(_NotLeaderCoordinator):
        async def config_version(self) -> int:
            return 4  # the cluster is already at version 4 when this node joins

    eng = await Engine.create(
        tmp_path / "clustered.db",
        poll_interval=0.02,
        coordinator=_SeededCoordinator(),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        await eng.start()
        assert eng._config_convergence is not None  # spawned in clustered mode
        # BACKLOG #5984: NOT spawned over this SQLite store, whose converge_state_cache is a no-op; the
        # engine warns instead of announcing a convergence nothing performs
        # (tests/test_backlog5984_state_convergence.py covers the converging profile).
        assert eng._state_convergence is None
        assert eng._applied_config_version == 4  # seeded → fresh node does not self-reload
    finally:
        await eng.stop()


# --- Step 6: engine reload(propagate=...) bumps the shared token (initiator side) ----


class _BumpRecordingCoordinator(_NotLeaderCoordinator):
    """A clustered coordinator that records bump_config_version calls and returns an incrementing
    version, so a test can prove an operator-initiated reload bumps the shared token exactly once and
    advances the initiator's applied version (the feedback-avoidance the convergence story relies on)."""

    def __init__(self) -> None:
        super().__init__()
        self.bumps = 0
        self._version = 0
        # The digest stored with _version, as the shared row holds the pair (vault BACKLOG #3109).
        self._digest: str | None = None

    async def config_version(self) -> int:
        return self._version

    def config_digest_cached(self, version: int) -> str | None:
        return self._digest if version == self._version else None

    async def bump_config_version(self, *, digest: str | None) -> int:
        self.bumps += 1
        self._version += 1
        self._digest = digest
        return self._version


def _minimal_config(cfgdir: Path, tmp_path: Path) -> None:
    """Write a minimal valid config dir (one inbound→handler→outbound graph) for an engine reload."""
    cfgdir.mkdir()
    inbox = tmp_path / f"in-{cfgdir.name}"
    inbox.mkdir()
    (cfgdir / "c.py").write_text(
        textwrap.dedent(
            f"""
            from messagefoundry import inbound, outbound, router, handler, Send, File
            inbound("in", File(directory={str(inbox)!r}, pattern="*.hl7", poll_seconds=0.05),
                    router="r")
            outbound("out", File(directory={str(tmp_path / f"out-{cfgdir.name}")!r}, filename="x.hl7"))

            @router("r")
            def route(msg):
                return ["h"]

            @handler("h")
            def handle(msg):
                return Send("out", msg)
            """
        ),
        encoding="utf-8",
    )


async def test_engine_operator_reload_propagate_bumps_and_advances_applied(tmp_path: Path) -> None:
    # The OPERATOR-initiated arm of config convergence (what /config/reload drives with
    # propagate=not dry_run): a successful non-dry-run reload in clustered mode bumps the shared token
    # exactly once AND advances THIS node's applied version to the bumped value, so the initiator's own
    # convergence loop sees no change and does not re-reload (feedback-avoidance).
    coord = _BumpRecordingCoordinator()
    cfgdir = tmp_path / "cfg"
    _minimal_config(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "propagate.db",
        poll_interval=0.05,
        config_dir=cfgdir,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        # The startup --config dir; the operator-initiated arm.
        outcome = await eng.reload_detail(propagate=True)
        assert coord.bumps == 1  # bumped exactly once on the operator reload
        assert eng._applied_config_version == 1  # advanced to the bumped value (no self re-reload)
        # The outcome names the version, so the operator's row and every follower's row carry the
        # same number (vault BACKLOG #3109).
        assert outcome.config_version == 1
    finally:
        await eng.stop()


async def test_engine_convergence_reload_does_not_propagate(tmp_path: Path) -> None:
    # The per-node convergence reload (propagate=False, the _converge_reload path) must NOT bump the
    # shared token — otherwise nodes would chase each other's reloads. Proven by a propagate=False
    # reload leaving the recorded bump count at zero.
    coord = _BumpRecordingCoordinator()
    cfgdir = tmp_path / "cfg"
    _minimal_config(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "noprop.db",
        poll_interval=0.05,
        config_dir=cfgdir,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        outcome = await eng.reload_detail(propagate=False)  # the convergence arm — must not bump
        assert coord.bumps == 0  # convergence reload never bumps
        assert outcome.config_version is None  # _converge_reload names the version it converged on
    finally:
        await eng.stop()


async def test_a_convergence_reload_hands_its_hooks_the_version_it_converged_on(
    tmp_path: Path,
) -> None:
    """vault BACKLOG #3109: ``_converge_reload`` hands the audit hook its outcome carrying the
    shared version it converged on. A reload that raises hands the failure hook the fault, that
    version and the set of rows already written for it, and is re-raised, so the runner still
    retries it. The set lives as long as the version keeps failing: a retry gets the same set, and
    a new version or a convergence starts an empty one. The API's writer uses it to write each
    distinct row once (tests/test_start_config_change_alert.py)."""
    coord = _BumpRecordingCoordinator()
    cfgdir = tmp_path / "cfg"
    _minimal_config(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "hooks.db",
        poll_interval=0.05,
        config_dir=cfgdir,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    applied: list[int | None] = []
    calls: list[tuple[type[Exception], int, frozenset[str]]] = []
    sets: list[set[str]] = []

    async def _audit(outcome: ReloadOutcome) -> None:
        applied.append(outcome.config_version)

    async def _failed(exc: Exception, version: int, reported: set[str]) -> None:
        calls.append((type(exc), version, frozenset(reported)))
        sets.append(reported)
        reported.add(type(exc).__name__)  # what the API's writer does once a row lands

    eng.convergence_reload_audit = _audit
    eng.convergence_reload_failed = _failed
    try:
        await eng._converge_reload(4)
        assert applied == [4] and calls == []
        assert coord.bumps == 0, "control: a convergence reload still bumps nothing"
        good = (cfgdir / "c.py").read_text(encoding="utf-8")
        (cfgdir / "c.py").write_text("this is not python (", encoding="utf-8")
        for version in (5, 5, 6):  # a retry of 5, as the runner's next tick makes, then 6
            with pytest.raises(WiringError):
                await eng._converge_reload(version)
        assert applied == [4]
        assert calls == [
            (WiringError, 5, frozenset()),
            (WiringError, 5, frozenset({"WiringError"})),  # the retry sees the row written
            (WiringError, 6, frozenset()),  # a new version starts empty
        ]
        assert sets[0] is sets[1] and sets[2] is not sets[1]
        # A version that converges drops its set, so a later failure of it starts empty.
        (cfgdir / "c.py").write_text(good, encoding="utf-8")
        await eng._converge_reload(6)
        (cfgdir / "c.py").write_text("this is not python (", encoding="utf-8")
        with pytest.raises(WiringError):
            await eng._converge_reload(6)
        assert applied == [4, 6] and calls[-1] == (WiringError, 6, frozenset())
        assert sets[-1] is not sets[2]
    finally:
        await eng.stop()


class _SiblingBumpCoordinator(_BumpRecordingCoordinator):
    """The bump-recording stand-in whose cached read answers the live version too, so a test that
    moves ``_version`` acts as a sibling's operator reload the convergence loop can see."""

    def config_version_cached(self) -> int:
        return self._version


async def test_the_initiators_digest_rides_the_bump_to_a_followers_convergence_outcome(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """vault BACKLOG #3109 step 1: an operator reload stores its own digest with the version it
    bumps, and a follower converging on that version hands its audit hook that digest beside its
    own. The two nodes share one coordinator, as two nodes share the ``cluster_config`` row, and
    load different bytes, so the pair is visibly two digests.

    The digest is read with the version: once the shared row has moved on to a later bump, a
    convergence on the earlier version names no initiator's digest rather than the later one's.
    What is stored but is not a digest names none either, and is logged."""
    coord = _SiblingBumpCoordinator()
    engines: list[Engine] = []
    for name in ("initiator", "follower"):
        cfgdir = tmp_path / name
        _minimal_config(cfgdir, tmp_path)
        eng = await Engine.create(
            tmp_path / f"{name}.db",
            poll_interval=0.05,
            config_dir=cfgdir,
            coordinator=coord,
            egress_settings=EgressSettings(deny_by_default=False),
        )
        eng.add_registry(load_config(cfgdir))
        await eng.start()
        engines.append(eng)
        # The test drives each convergence itself; a live runner would add its own outcomes
        # once its interval passed, as it can on a loaded machine.
        assert eng._config_convergence is not None
        await eng._config_convergence.stop()
    initiator, follower = engines
    outcomes: list[ReloadOutcome] = []

    async def _audit(outcome: ReloadOutcome) -> None:
        outcomes.append(outcome)

    follower.convergence_reload_audit = _audit
    try:
        bumped = await initiator.reload_detail(propagate=True)
        assert bumped.config_version == 1 and bumped.initiator_digest is None
        stored = coord.config_digest_cached(1)
        assert stored == shared_digest_text(initiator.loaded_config_fingerprint)
        initiator_digest = shared_digest_of(stored)
        assert initiator_digest is not None
        assert initiator_digest["fingerprint"] == config_fingerprint(tmp_path / "initiator")
        assert initiator_digest["scheme"] == FINGERPRINT_SCHEME
        assert set(initiator_digest) == {"fingerprint", "scheme"}, "no files count, no git head"

        await follower._converge_reload(coord.config_version_cached())
        (converged,) = outcomes
        assert converged.config_version == 1
        assert converged.initiator_digest == initiator_digest
        own = (converged.fingerprint or {}).get("fingerprint")
        assert own == config_fingerprint(tmp_path / "follower") != initiator_digest["fingerprint"]

        # The row has moved on to version 2 before a convergence on 1 reads it: no digest, since
        # the one stored now is version 2's.
        await initiator.reload_detail(propagate=True)
        assert coord.config_version_cached() == 2 and coord.config_digest_cached(2) is not None
        await follower._converge_reload(1)
        assert outcomes[-1].config_version == 1 and outcomes[-1].initiator_digest is None

        coord._digest = '{"fingerprint": 7}'  # stored, but not a digest
        with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
            await follower._converge_reload(2)
            await follower._converge_reload(2)  # a retry of the same version
        assert outcomes[-1].initiator_digest is None
        assert caplog.text.count("is not a digest") == 1, "logged once per version"

        # A coordinator that raises reading the digest costs the row its digest, never the reload.
        def _raises(version: int) -> str | None:
            raise RuntimeError("cache unreadable")

        coord.config_digest_cached = _raises  # type: ignore[method-assign]
        caplog.clear()
        with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
            await follower._converge_reload(3)
        assert outcomes[-1].config_version == 3 and outcomes[-1].initiator_digest is None
        assert "could not be read (RuntimeError)" in caplog.text
    finally:
        for eng in engines:
            await eng.stop()


def test_a_shared_digest_reads_back_only_as_a_digest() -> None:
    """vault BACKLOG #3109: the text a bump stores keeps what a comparison needs and reads back as
    that; another node wrote it, so anything else reads as no digest at all."""
    detail: dict[str, object] = {
        "fingerprint": "a" * 64,
        "scheme": FINGERPRINT_SCHEME,
        "files": 3,
        "git_head": "b" * 40,
        "unreadable_files": ["x.py"],
    }
    text = shared_digest_text(detail)
    assert shared_digest_of(text) == {
        "fingerprint": "a" * 64,
        "scheme": FINGERPRINT_SCHEME,
        "unreadable_files": ["x.py"],
    }
    assert shared_digest_text(None) is None
    assert shared_digest_text({"scheme": FINGERPRINT_SCHEME, "files": 0}) is None, "no fold"
    assert shared_digest_text({"fingerprint": "a" * 64}) is None, "no scheme: not comparable"
    assert shared_digest_text({"fingerprint": "a" * 64, "scheme": ""}) is None, "empty scheme"
    long_list = {"fingerprint": "a" * 64, "scheme": "s", "unreadable_files": ["x" * 70_000]}
    assert shared_digest_text(long_list) is None, "over the bound: stored as unknown"
    assert shared_digest_of(None) is None
    assert shared_digest_of(7) is None, "not text"
    fold = '"fingerprint": "' + "a" * 64 + '"'
    assert shared_digest_of("{" + fold + ', "scheme": "s"}') is not None, "control: a digest"
    for bad in (
        "not json",
        "[1]",
        "{" + fold + "}",  # no scheme
        "{" + fold + ', "scheme": ""}',  # an empty scheme
        '{"fingerprint": "", "scheme": "s"}',  # no fold
        '{"fingerprint": "f", "scheme": "s"}',  # a fold that is not a SHA-256 in hex
        '{"fingerprint": "' + "A" * 64 + '", "scheme": "s"}',  # nor upper-case hex
        "{" + fold + ', "scheme": "s", "unreadable_files": "x.py"}',  # not a list
        "{" + fold + ', "scheme": "s", "unreadable_files": null}',  # a value it never writes
        "{" + fold + ', "scheme": "s", "unreadable_files": []}',  # nor an empty list
        "{" + fold + ', "scheme": "s", "files": 1}',  # a key it never writes
        "{" + fold + ', "scheme": "s", "scheme": "t"}',  # a repeated key, read two ways
        "{" + fold + ', "scheme": "' + "s" * 70_000 + '"}',  # over the bound
        "[" * 5_000,  # json's depth limit, which is no ValueError, inside the length bound
    ):
        assert shared_digest_of(bad) is None, bad[:80]


async def test_a_digest_the_bump_cannot_share_is_stored_as_unknown_and_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """vault BACKLOG #3109: a digest the shared text cannot carry, such as one over the length
    bound, is stored as unknown. The initiator logs it, since a follower reads the stored NULL as
    a digest that was never taken."""
    import messagefoundry.config.fingerprint as fingerprint_module

    coord = _BumpRecordingCoordinator()
    cfgdir = tmp_path / "cfg"
    _minimal_config(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.05,
        config_dir=cfgdir,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
            await eng.reload_detail(propagate=True)
        assert coord.bumps == 1 and coord.config_digest_cached(1) is not None, "control"
        assert "stored it as unknown" not in caplog.text
        monkeypatch.setattr(fingerprint_module, "shared_digest_text", lambda detail: None)
        with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
            await eng.reload_detail(propagate=True)
        assert coord.bumps == 2 and coord.config_digest_cached(2) is None
        assert "stored it as unknown" in caplog.text

        # A bump that fails stores nothing, so nothing is said to be stored.
        async def _fails(*, digest: str | None) -> int:
            raise RuntimeError("cluster_config is unreachable")

        monkeypatch.setattr(coord, "bump_config_version", _fails)
        caplog.clear()
        with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
            await eng.reload_detail(propagate=True)
        assert "bump after reload failed" in caplog.text, "control: the bump was tried"
        assert "stored it as unknown" not in caplog.text

        # Past the swap, a fault preparing the digest fails nothing: the bump still runs, with
        # the digest as unknown, whichever of the two reads raised.
        def _raises(detail: object) -> None:
            raise TypeError("not a digest mapping")

        for name in ("shared_digest_text", "digest_coverage"):
            monkeypatch.undo()
            if name == "digest_coverage":
                monkeypatch.setattr(fingerprint_module, "shared_digest_text", lambda detail: None)
            monkeypatch.setattr(fingerprint_module, name, _raises)
            bumps = coord.bumps
            caplog.clear()
            with caplog.at_level("WARNING", logger="messagefoundry.pipeline.engine"):
                outcome = await eng.reload_detail(propagate=True)
            assert outcome.failures == () and coord.bumps == bumps + 1, name
            assert outcome.config_version == coord.bumps
            assert coord.config_digest_cached(coord.bumps) is None
            assert "could not be prepared to share (TypeError)" in caplog.text, name
            (record,) = [r for r in caplog.records if "prepared to share" in r.getMessage()]
            assert record.levelname == "WARNING" and record.exc_info is not None
    finally:
        await eng.stop()


@pytest.mark.parametrize("backend", ["DbCoordinator", "SqlServerCoordinator"])
def test_a_bad_stamp_caches_the_new_version_with_no_digest(backend: str) -> None:
    """vault BACKLOG #3109: the digest is advisory, so a row whose stamp cannot be read still moves
    the cached version, beside no digest rather than the previous one."""
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    coord: DbCoordinator | SqlServerCoordinator = (
        DbCoordinator(None, "n") if backend == "DbCoordinator" else SqlServerCoordinator(None, "n")
    )
    good = {"config_version": 4, "config_digest": "d4", "config_digest_version": 4}
    assert coord._cache_config_row(good) == 4, "control"
    assert coord.config_digest_cached(4) == "d4"
    rows: tuple[dict[str, object], ...] = (
        {"config_version": 5, "config_digest": "d5"},  # no stamp column
        {"config_version": 6, "config_digest": "d6", "config_digest_version": "6"},
        {"config_version": 7, "config_digest": "d7", "config_digest_version": 6},
        {"config_version": 8, "config_digest": 8, "config_digest_version": 8},
    )
    for version, bad in enumerate(rows, start=5):
        assert coord._cache_config_row(bad) == version
        assert coord.config_version_cached() == version
        assert coord.config_digest_cached(version) is None, bad


@pytest.mark.parametrize("backend", ["DbCoordinator", "SqlServerCoordinator"])
def test_a_stamp_fault_is_logged_once_per_version(
    backend: str, caplog: pytest.LogCaptureFixture
) -> None:
    """vault BACKLOG #3109: a fault that voids the digest is logged, once per version however
    often the tick refreshes, and a stamp naming an older version is no fault."""
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    coord: DbCoordinator | SqlServerCoordinator = (
        DbCoordinator(None, "n") if backend == "DbCoordinator" else SqlServerCoordinator(None, "n")
    )
    bad = {"config_version": 5, "config_digest": "d5", "config_digest_version": "5"}
    with caplog.at_level("WARNING"):
        coord._cache_config_row({**bad, "config_digest_version": 4})  # an older stamp: no fault
        assert "reads as unknown" not in caplog.text, "control"
        coord._cache_config_row(bad)
        coord._cache_config_row(bad)  # the next tick's refresh
        coord._cache_config_row({**bad, "config_version": 6})
    assert caplog.text.count("reads as unknown") == 2
    assert "version 5 has a stamp that is not an integer (str)" in caplog.text


def test_a_stored_digest_belongs_only_to_the_version_stamped_beside_it() -> None:
    """vault BACKLOG #3109: a bump stamps the digest with the version it writes. A bump by an
    engine that writes no digest moves the version and leaves the previous stamp, so the digest
    left behind is not set beside the new version."""
    row: dict[str, object] = {
        "config_version": 4,
        "config_digest": "d",
        "config_digest_version": 4,
    }
    assert stamped_config_digest(row, 4) == ("d", None), "control: stamped with its own version"
    assert stamped_config_digest(row, 5) == (None, None), "a later, unstamped bump: no fault"
    assert stamped_config_digest({**row, "config_digest_version": None}, 4) == (None, None)
    assert stamped_config_digest({**row, "config_digest": None}, 4) == (None, None)
    # The stamp is read as the store reads its audit seq: an int that is not a bool.
    for bad in (True, 4.0, Decimal("4"), "4", "1e3000000", b"4"):
        digest, fault = stamped_config_digest({**row, "config_digest_version": bad}, 4)
        assert digest is None and fault is not None, bad
    # A stamp newer than the version no bump writes, so it is a fault; an older one is not.
    assert stamped_config_digest(row, 3) == (None, "has a stamp (4) newer than its version")
    assert stamped_config_digest({**row, "config_digest": 7}, 4)[1] is not None, "not text"
    assert stamped_config_digest({"config_version": 4}, 4)[1] is not None, "no digest columns"


@pytest.mark.parametrize("seed_first", [True, False], ids=["seeded_before_load", "seeded_at_start"])
async def test_a_sibling_reload_between_the_first_load_and_start_is_converged_on(
    tmp_path: Path, seed_first: bool
) -> None:
    """vault BACKLOG #3076 item 2: a sibling changes the shared directory and bumps the version
    after this node's first load read it, and before ``start()`` seeds the version. Seeded before
    the load, the bump is ahead of the seed and the node converges on the sibling's graph. The
    ``seeded_at_start`` arm is the old order, and the control: it reads the bump as applied, so the
    node keeps the graph it loaded before the sibling's reload."""
    coord = _SiblingBumpCoordinator()
    cfgdir = tmp_path / "cfg"
    _minimal_config(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "seed.db",
        poll_interval=0.05,
        config_dir=cfgdir,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        if seed_first:
            await eng.seed_config_version()  # what the API lifespan runs before its first load
        eng.add_registry(load_config(cfgdir))
        # The sibling's change, in the window: a second inbound on disk, and the version bump.
        inbox2 = tmp_path / "in-2"
        inbox2.mkdir()
        with (cfgdir / "c.py").open("a", encoding="utf-8") as fh:
            fh.write(
                f"inbound('in2', File(directory={str(inbox2)!r}, pattern='*.hl7', "
                "poll_seconds=0.05), router='r')\n"
            )
        coord._version = 1  # the sibling's bump
        await eng.start()
        assert eng._config_convergence is not None
        # The loop's first pass runs at once. It advances the applied version only after its
        # reload, so waiting on the version waits the reload out; no second pass runs beside it.
        for _ in range(500):
            if eng._applied_config_version == 1:
                break
            await asyncio.sleep(0.02)
        rr = eng.registry_runner
        assert rr is not None
        assert eng._applied_config_version == 1, "control: both arms end at the shared version"
        inbounds = sorted(rr.registry.inbound)
        if seed_first:
            assert inbounds == ["in", "in2"], "the node converged on the sibling's graph"
            assert eng.last_reload_dir == cfgdir.resolve()
        else:
            assert inbounds == ["in"], "control: seeded late, the bump read as already applied"
            assert eng.last_reload_dir is None
    finally:
        await eng.stop()


async def test_a_failed_early_seed_falls_back_to_the_start_seed(tmp_path: Path) -> None:
    """vault BACKLOG #3076 item 2: the early seed never refuses a start. A read that fails leaves
    ``start()`` to seed, as it did before."""

    class _FailsOnce(_SiblingBumpCoordinator):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        async def config_version(self) -> int:
            self.calls += 1
            if self.calls == 1:
                raise ConnectionError("synthetic: the store is not answering yet")
            return self._version

    coord = _FailsOnce()
    coord._version = 3
    eng = await Engine.create(
        tmp_path / "fallback.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    try:
        await eng.seed_config_version()  # logs and returns
        assert coord.calls == 1 and eng._applied_config_version == 0
        await eng.start()
        assert coord.calls == 2, "start() read the version itself"
        assert eng._applied_config_version == 3
    finally:
        await eng.stop()


# --- Step 6b: StateConvergenceRunner read-throughs newer transform-state (no DB) ----


async def test_state_convergence_runner_returns_refreshed_namespaces() -> None:
    # A converge callback that reports a refreshed namespace → converge_once surfaces it unchanged.
    async def fake_converge() -> list[str]:
        return ["ns1"]

    runner = StateConvergenceRunner(converge=fake_converge, interval_seconds=10.0)
    assert await runner.converge_once() == ["ns1"]


async def test_state_convergence_runner_isolates_errors() -> None:
    # A converge that raises must NOT propagate: converge_once swallows it (logs the class only, alerts)
    # and returns [] so the supervised loop keeps going and retries next interval.
    async def bad_converge() -> list[str]:
        raise RuntimeError("decrypt boom")

    runner = StateConvergenceRunner(converge=bad_converge, interval_seconds=10.0)
    assert await runner.converge_once() == []  # isolated, not raised


# --- build_coordinator backend dispatch (no DB; stub stores) ----------------


def _dispatch_store(backend: str, db_schema: str | None = None) -> SimpleNamespace:
    """A stub store build_coordinator dispatches on ``backend``, carrying ``db_schema``."""
    settings = SimpleNamespace(backend=SimpleNamespace(value=backend), db_schema=db_schema)
    return SimpleNamespace(_pool=object(), _owner="host:1:abcd", _settings=settings)


def test_build_coordinator_dispatches_sqlserver_to_its_own_coordinator() -> None:
    # A SQL Server store ALSO exposes a `_pool` (aioodbc), but DbCoordinator drives asyncpg — so it must
    # be dispatched to SqlServerCoordinator, not the (crashing) DbCoordinator path. Stub store; no DB.
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    coord = build_coordinator(_dispatch_store("sqlserver"), ClusterSettings(enabled=True))
    assert isinstance(coord, SqlServerCoordinator)
    assert coord.node_id == "host:1:abcd"  # reuses store._owner as the node id


def test_build_coordinator_postgres_still_gets_dbcoordinator() -> None:
    # Dispatch must NOT regress the Postgres path: a non-sqlserver store with a pool still gets DbCoordinator.
    coord = build_coordinator(_dispatch_store("postgres"), ClusterSettings(enabled=True))
    assert isinstance(coord, DbCoordinator)


def test_sqlserver_lease_identity_ignores_db_schema() -> None:
    # Installs differing only in db_schema share every SQL Server table, so they must share one lease
    # and one DDL lock. The reasoning: StoreSettings._db_schema_backend.
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    coords = [
        build_coordinator(_dispatch_store("sqlserver", schema), ClusterSettings(enabled=True))
        for schema in (None, "tenant_a", "tenant_b")
    ]
    assert all(isinstance(c, SqlServerCoordinator) for c in coords)
    assert {c.lease_key() for c in coords} == {"mefor_cluster_leader"}
    assert {c._lock_key for c in coords if isinstance(c, SqlServerCoordinator)} == {
        "mefor_cluster_nodes"
    }


# --- ADR 0096: SqlServerCoordinator leader preference (DB-free unit) ---------


async def test_sqlserver_non_promotable_claim_touches_no_db() -> None:
    # The promotable=False short-circuit is backend-agnostic: the SQL Server coordinator must return
    # not-held BEFORE issuing any store query (the DbCoordinator path is proven in test_cluster_lease).
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    class _Store:
        async def _fetchone(self, *a: object, **k: object) -> object:
            raise AssertionError("non-promotable node must not query the store to claim")

        # The claim's and the paused owner read's entry point (ADR 0157 Inc 0, BACKLOG #5064).
        _fetchone_clamped = _fetchone

    coord = SqlServerCoordinator(_Store(), "N", promotable=False)
    # Even if it were somehow already leader, the tick demotes it without a DB round-trip.
    coord._is_leader = True
    coord._last_renew_ok = 0.0
    coord._leader_epoch = 1
    assert await coord._claim_or_renew_lease() is False
    await coord._maintain_leadership()
    assert coord.is_leader() is False
    assert coord.current_epoch() is None


def test_sqlserver_coordinator_stores_leader_preference_knobs() -> None:
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    coord = SqlServerCoordinator(object(), "N", acquire_delay_seconds=5.0, promotable=False)
    assert coord._acquire_delay == 5.0 and coord._promotable is False


# --- ADR 0056 slice 1: the planned-failover seam (backend-agnostic units) ----


async def test_null_coordinator_step_down_releases_nothing() -> None:
    # Single-node holds no lease and has no standby, so the seam reports (False, None) rather than
    # pretending a failover happened. POST /cluster/stepdown never reaches here (it refuses a
    # single-node caller with 400 first), but the Protocol answer must still be truthful.
    c = NullCoordinator("solo")
    assert await c.step_down_leadership(sibling_acquire_delay_seconds=0.0) == (False, None, False)
    assert c.is_leader() is True  # and single-node stays leader, byte-identically


async def test_sqlserver_step_down_mirrors_the_postgres_seam() -> None:
    # The SQL Server coordinator is the DbCoordinator's lockstep sibling, so the seam must behave the
    # same: expire the lease we own, report (True, released_at, True), demote the cached gate, drop the H1
    # token, fire the demotion edge, and pause this node's own claim so it cannot renew itself back in.
    # (The DbCoordinator half is proven against the fake lease pool in tests/test_cluster_lease.py.)
    from messagefoundry.pipeline.cluster_sqlserver import SqlServerCoordinator

    class _Store:
        def __init__(self) -> None:
            self.executed: list[str] = []

        async def _execute(self, sql: str, params: object = None) -> int:
            self.executed.append(sql)
            return 1  # the owner-scoped release matched this node's row

        async def _execute_clamped(self, sql: str, params: object, **k: object) -> int:
            return await self._execute(sql, params)  # the release's entry point (BACKLOG #5064)

        async def _fetchone(self, sql: str, *a: object, **k: object) -> object:
            # Since BACKLOG #1986 a paused node READS the lease owner, to lift the pause once a
            # successor holds the row. It must still never send the claim.
            if sql == "SELECT owner FROM leader_lease WHERE lease_key = ?":
                return {"owner": "N"}  # the row this node released still names it
            raise AssertionError("a paused node must not send the claim")

        # The claim's and the paused owner read's entry point (ADR 0157 Inc 0, BACKLOG #5064).
        _fetchone_clamped = _fetchone

    store = _Store()
    coord = SqlServerCoordinator(store, "N", heartbeat_seconds=10.0, monotonic=lambda: 0.0)
    fired: list[int] = []
    coord.set_on_demote(lambda: fired.append(1))
    coord._is_leader = True
    coord._last_renew_ok = 0.0
    coord._leader_epoch = 3

    was_leader, released_at, lease_released = await coord.step_down_leadership(
        sibling_acquire_delay_seconds=0.0
    )

    assert was_leader is True and released_at is not None and lease_released is True
    assert coord.is_leader() is False and coord.current_epoch() is None
    assert any("UPDATE leader_lease" in sql for sql in store.executed)
    assert fired == [1]
    assert coord._no_claim_until == 20.0  # two heartbeats
    # Inside the pause, with the row still naming this node, the claim is never sent (the fake
    # raises on it), and the pause stays armed.
    assert await coord._claim_or_renew_lease() is False
    assert coord._no_claim_until == 20.0
    # A second stepdown releases nothing and issues no further write.
    writes = len(store.executed)
    assert await coord.step_down_leadership(sibling_acquire_delay_seconds=0.0) == (
        False,
        None,
        False,
    )
    assert len(store.executed) == writes


@pytest.mark.parametrize(
    "field",
    [
        "heartbeat_seconds",
        "node_timeout_seconds",
        "reclaim_interval_seconds",
        "leader_lease_ttl_seconds",
        "leader_fence_timeout_seconds",
        "lease_renew_timeout_seconds",
    ],
)
@pytest.mark.parametrize("value", [float("nan"), float("inf"), float("-inf")])
def test_cluster_timing_fields_refuse_a_non_finite_value(field: str, value: float) -> None:
    """BACKLOG #5771: NaN compares False with everything, so a ``<= 0`` check passed it, and an
    infinity passed too. Before the fix at least ``node_timeout_seconds`` and
    ``reclaim_interval_seconds`` loaded NaN, and the lease TTL loaded infinity."""
    with pytest.raises(ValueError, match="must be a finite number > 0"):
        ClusterSettings.model_validate({field: value})


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("heartbeat_seconds", 10.0),
        ("node_timeout_seconds", 30.0),
        ("reclaim_interval_seconds", 1e6),
        ("leader_lease_ttl_seconds", 30.0),
        ("leader_fence_timeout_seconds", 20.0),
        ("lease_renew_timeout_seconds", 2.0),
    ],
)
def test_cluster_timing_fields_still_take_a_finite_value_set_explicitly(
    field: str, value: float
) -> None:
    """The negative control for the non-finite refusal. Each value is SET, since pydantic does not
    run a field validator on a default, so each reaches the changed validator."""
    settings = ClusterSettings.model_validate({field: value})
    assert getattr(settings, field) == value
    assert field in settings.model_fields_set
