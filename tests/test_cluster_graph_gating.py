# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Active-passive graph gating (Workstream A1/A3/A4) — the always-run unit tests (no DB needed).

These prove the engine runs the wired graph **only while this node holds leadership**: a clustered
follower stays warm without binding listeners or running workers, a node starts the graph on
acquiring leadership and stops it on losing it, and single-node stays byte-identical (the graph is
brought up directly at start()). The live multi-node behaviour against a real Postgres lands with the
failover suite (Increment 3); here the leadership gate is a controllable stand-in coordinator.
"""

from __future__ import annotations

import asyncio
import textwrap
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline.cluster import NullCoordinator
from messagefoundry.pipeline.engine import Engine, _SupportsDemoteHook
from messagefoundry.pipeline.wiring_runner import TeardownReason


class _FlipCoordinator(NullCoordinator):
    """A clustered coordinator whose leadership is flippable by a test (``leader`` attribute), so the
    engine's graph supervisor can be driven through acquire/lose deterministically. ``is_clustered`` is
    True (the active-passive path); ``reclaims_inflight`` stays False (NullCoordinator) so the engine
    spawns no Postgres-only leader sweep against the SQLite test store."""

    def __init__(self, *, leader: bool = False) -> None:
        super().__init__(node_id="flip")
        self.leader = leader

    def is_leader(self) -> bool:
        return self.leader

    def is_clustered(self) -> bool:
        return True


def _minimal_graph(
    cfgdir: Path, tmp_path: Path, *, extra_inbound: str | None = None, dirs_of: str | None = None
) -> None:
    """``dirs_of`` names the config dir whose ``in`` and ``out`` directories this graph reuses, so
    a reload to it changes only what ``extra_inbound`` adds."""
    cfgdir.mkdir()
    tag = dirs_of or cfgdir.name
    inbox = tmp_path / f"in-{tag}"
    inbox.mkdir(exist_ok=True)
    extra = ""
    if extra_inbound is not None:
        extra_box = tmp_path / f"{extra_inbound}-{cfgdir.name}"
        extra_box.mkdir()
        extra = (
            f"inbound({extra_inbound!r}, File(directory={str(extra_box)!r}, pattern='*.hl7', "
            "poll_seconds=0.05), router='r')"
        )
    (cfgdir / "c.py").write_text(
        textwrap.dedent(
            f"""
            from messagefoundry import inbound, outbound, router, handler, Send, File
            inbound("in", File(directory={str(inbox)!r}, pattern="*.hl7", poll_seconds=0.05),
                    router="r")
            {extra}
            outbound("out", File(directory={str(tmp_path / f"out-{tag}")!r}, filename="x.hl7"))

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


async def test_clustered_follower_does_not_start_the_graph(tmp_path: Path) -> None:
    # A clustered node that is NOT the leader stays warm: the registry runner is never started (no
    # listeners bound, no workers running), but the engine itself is up (coordinator + convergence).
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _FlipCoordinator(leader=False)
    eng = await Engine.create(
        tmp_path / "follower.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        assert eng._registry_runner is not None
        assert eng._registry_runner.running is False  # standby: graph not running
        assert eng._graph_supervisor is not None  # but the supervisor is watching for promotion
    finally:
        await eng.stop()


async def test_clustered_leader_starts_the_graph_at_startup(tmp_path: Path) -> None:
    # A clustered node that is already the leader at start() brings the graph up synchronously (the
    # immediate reconcile), so it is processing right after start() — no poll-interval delay.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _FlipCoordinator(leader=True)
    eng = await Engine.create(
        tmp_path / "leader.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        assert eng._registry_runner is not None and eng._registry_runner.running is True
    finally:
        await eng.stop()


async def test_reconcile_starts_on_promotion_and_stops_on_demotion(tmp_path: Path) -> None:
    # Drive the reconcile directly (no loop timing): a follower's graph is stopped; on promotion the
    # next reconcile starts it; on demotion the next reconcile stops it again. This is the failover
    # behaviour the supervisor loop polls for.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _FlipCoordinator(leader=False)
    eng = await Engine.create(
        tmp_path / "flip.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        assert eng._registry_runner is not None
        assert eng._registry_runner.running is False  # standby

        coord.leader = True
        await eng._reconcile_graph()
        assert eng._registry_runner.running is True  # promoted → graph up

        coord.leader = False
        await eng._reconcile_graph()
        assert eng._registry_runner.running is False  # demoted → graph down

        coord.leader = True
        await eng._reconcile_graph()
        assert eng._registry_runner.running is True  # re-promoted → graph back up (restartable)
    finally:
        await eng.stop()


class _EpochCoordinator(_FlipCoordinator):
    """A flippable clustered coordinator that ALSO reports an H1 leader epoch + lease key, so the test
    can prove the engine pushes them into the store on promotion, RE-STAMPS them while leader+running
    (ADR 0157 D2), and RETAINS them on demotion (C4) — the store↔coordinator wiring (the store never
    imports the coordinator; the engine pushes — ARCH-6)."""

    def __init__(self, *, epoch: int, lease_key: str) -> None:
        super().__init__(leader=False)
        self._epoch = epoch
        self._lease_key = lease_key

    def current_epoch(self) -> int | None:
        return self._epoch if self.leader else None

    def lease_key(self) -> str | None:
        return self._lease_key


async def test_engine_pushes_leader_epoch_into_store_on_promotion(tmp_path: Path) -> None:
    # H1 store↔coordinator wiring: on promotion the engine reads the coordinator's held epoch + lease key
    # and pushes them into the store (store.set_leader_epoch), BEFORE workers drain. The store never
    # imports the coordinator — the engine is the one-way bridge.
    #
    # ADR 0157 C4 INVERTED THE DEMOTION HALF of this test. It used to assert that demotion pushes
    # (None, None) "to clear the fence". That is exactly backwards: the store OMITS the guard entirely
    # when the epoch is None, so clearing on demotion DISARMS the fence at the one moment it matters —
    # while a superseded ex-leader may still be mid-teardown and mid-write. The epoch is now RETAINED.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _EpochCoordinator(epoch=7, lease_key="public:mefor_cluster_leader")
    eng = await Engine.create(
        tmp_path / "epoch.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))

    pushes: list[tuple[int | None, str | None]] = []
    orig = eng.store.set_leader_epoch

    def _spy(epoch: int | None, *, lease_key: str | None = None) -> None:
        pushes.append((epoch, lease_key))
        orig(epoch, lease_key=lease_key)

    eng.store.set_leader_epoch = _spy  # type: ignore[method-assign]
    await eng.start()
    try:
        assert eng._registry_runner is not None
        assert pushes == []  # follower at start: graph not started, nothing pushed yet

        coord.leader = True
        await eng._reconcile_graph()  # promotion → push (7, lease_key)
        assert (7, "public:mefor_cluster_leader") in pushes

        coord.leader = False
        await eng._reconcile_graph()  # demotion → the held epoch is RETAINED, not cleared
        # The pinned invariant, asserted as a membership test rather than on pushes[-1] alone: a
        # background supervisor poll can interleave here, and D2 re-stamps on every leader+running pass,
        # so the list length is nondeterministic — but a (None, None) must NEVER appear at all.
        assert (None, None) not in pushes
        assert pushes[-1] == (7, "public:mefor_cluster_leader")
    finally:
        await eng.stop()


async def test_reconcile_restamps_the_epoch_while_leader_and_running(tmp_path: Path) -> None:
    # ADR 0157 D2. _start_graph is the only OTHER push site, so without this branch a bring-up that spans
    # demote → foreign takeover → re-acquire leaves the store holding a STALE epoch with neither of the
    # other two branches ever matching again — a live leader that (post-C5) claims NOTHING, silently.
    # Mutation: delete the `is_leader() and running` elif in _reconcile_graph and this fails.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _EpochCoordinator(epoch=7, lease_key="public:mefor_cluster_leader")
    eng = await Engine.create(
        tmp_path / "restamp.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))

    pushes: list[tuple[int | None, str | None]] = []
    orig = eng.store.set_leader_epoch

    def _spy(epoch: int | None, *, lease_key: str | None = None) -> None:
        pushes.append((epoch, lease_key))
        orig(epoch, lease_key=lease_key)

    eng.store.set_leader_epoch = _spy  # type: ignore[method-assign]
    await eng.start()
    try:
        coord.leader = True
        await eng._reconcile_graph()  # promotion → (7, key)
        assert eng._registry_runner is not None and eng._registry_runner.running

        # The lease was re-acquired with a bumped epoch while this node stayed leader+running.
        coord._epoch = 9
        await eng._reconcile_graph()
        assert pushes[-1] == (9, "public:mefor_cluster_leader")
    finally:
        await eng.stop()


async def test_reconcile_is_idempotent_while_leader(tmp_path: Path) -> None:
    # A second reconcile while already leader+running must NOT re-start the graph (the runner's own
    # running guard makes _start_graph a no-op), so repeated supervisor polls are harmless.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _FlipCoordinator(leader=True)
    eng = await Engine.create(
        tmp_path / "idem.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        assert eng._registry_runner is not None and eng._registry_runner.running is True
        await eng._reconcile_graph()
        await eng._reconcile_graph()
        assert eng._registry_runner.running is True  # still up, no churn
    finally:
        await eng.stop()


class _LeaderThenLostCoordinator(NullCoordinator):
    """Clustered; reports leader for the first ``true_calls`` is_leader() reads, then False — to
    simulate leadership lost DURING a slow _start_graph (a fence mid-bring-up). _reconcile_graph reads
    is_leader() once to enter _start_graph, then re-checks after it returns; the re-check must see the
    loss and stop the graph straight back down."""

    def __init__(self, *, true_calls: int) -> None:
        super().__init__(node_id="lost")
        self._remaining = true_calls

    def is_leader(self) -> bool:
        if self._remaining > 0:
            self._remaining -= 1
            return True
        return False

    def is_clustered(self) -> bool:
        return True


async def test_leadership_lost_during_start_graph_tears_back_down(tmp_path: Path) -> None:
    # Finding-3 guard: if leadership is lost mid-_start_graph, _reconcile_graph's post-start re-check
    # must stop the graph in the same pass — a demoted node never keeps the graph running. The
    # coordinator reports leader for exactly the entry check, then not-leader for the re-check.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _LeaderThenLostCoordinator(true_calls=1)
    eng = await Engine.create(
        tmp_path / "lost.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    # start() runs the immediate reconcile: enter _start_graph (leader), re-check (not leader) → stop.
    await eng.start()
    try:
        assert eng._registry_runner is not None
        assert eng._registry_runner.running is False  # started then torn straight back down
    finally:
        await eng.stop()


async def test_single_node_starts_graph_directly_no_supervisor(tmp_path: Path) -> None:
    # Single-node (NullCoordinator, is_clustered False): the graph is brought up directly at start()
    # (byte-identical) and NO graph supervisor is spawned.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    eng = await Engine.create(
        tmp_path / "single.db",
        poll_interval=0.05,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    try:
        assert eng._registry_runner is not None and eng._registry_runner.running is True
        assert eng._graph_supervisor is None  # never spawned single-node
    finally:
        await eng.stop()


class _ReclaimingFlipCoordinator(NullCoordinator):
    """Mimics the SqlServerCoordinator profile: clustered + ``reclaims_inflight`` True (so the engine
    SKIPS the unconditional startup reset), but on a SQLite store with no ``reclaim_expired_leases`` —
    so ``_leader_maintenance`` stays None and failover recovery must come from the on-promotion
    ``reset_stale_inflight`` in ``_start_graph``."""

    def __init__(self, *, leader: bool = False) -> None:
        super().__init__(node_id="flip")
        self.leader = leader

    def is_leader(self) -> bool:
        return self.leader

    def is_clustered(self) -> bool:
        return True

    def reclaims_inflight(self) -> bool:
        return True


async def test_active_passive_recovers_inflight_on_promotion(tmp_path: Path) -> None:
    # Active-passive without per-row leases (SQL Server profile): startup skips the unconditional reset
    # (reclaims_inflight True), and there is no leader reclaim sweep (the SQLite store has no
    # reclaim_expired_leases), so the ONLY in-flight recovery is the on-promotion reset_stale_inflight in
    # _start_graph. A booting standby must not reset (would steal the primary's rows); a promoted node must.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _ReclaimingFlipCoordinator(leader=False)
    eng = await Engine.create(
        tmp_path / "ap.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))

    calls: list[int] = []
    orig = eng.store.reset_stale_inflight

    async def _spy(*a: Any, **k: Any) -> int:
        calls.append(1)
        return await orig(*a, **k)

    eng.store.reset_stale_inflight = _spy  # type: ignore[method-assign]
    await eng.start()
    try:
        assert eng._leader_maintenance is None  # SQLite has no reclaim sweep
        assert (
            calls == []
        )  # booting standby must NOT reset (no startup reset, not leader → no _start_graph)
        coord.leader = True
        await eng._reconcile_graph()  # promotion
        assert eng._registry_runner is not None and eng._registry_runner.running is True
        assert len(calls) == 1  # recovered the prior leader's in-flight rows exactly on promotion
    finally:
        await eng.stop()


async def test_postgres_promotion_uses_recover_on_promotion_not_sweep(tmp_path: Path) -> None:
    # #293: on the per-row-lease (Postgres) profile, _start_graph's promotion recovery is the
    # owner-scoped, lease-BLIND recover_on_promotion (re-pend the prior leader's rows + take over its
    # lane leases at once) — NOT the lease-gated periodic sweep (which recovers nothing until the ~60s
    # TTL ages out, the bug) and NOT the SQL Server reset_stale_inflight branch. Give the SQLite test
    # store the two Postgres-only methods so _leader_maintenance is spawned, then spy the on-promotion call.
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _ReclaimingFlipCoordinator(leader=False)
    eng = await Engine.create(
        tmp_path / "pg_ap.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))

    promotion_calls: list[float | None] = []
    reset_calls: list[int] = []

    async def _reclaim(now: float | None = None, *, stage: str | None = None) -> int:
        return (
            0  # a no-op sweep, just so hasattr → _leader_maintenance is spawned (Postgres profile)
        )

    async def _recover(*, now: float | None = None) -> int:
        promotion_calls.append(now)
        return 0

    orig_reset = eng.store.reset_stale_inflight

    async def _reset_spy(*a: object, **k: object) -> int:
        reset_calls.append(1)
        return await orig_reset(*a, **k)  # type: ignore[arg-type]

    eng.store.reclaim_expired_leases = _reclaim  # type: ignore[attr-defined]
    eng.store.recover_inflight_on_promotion = _recover  # type: ignore[attr-defined]
    eng.store.reset_stale_inflight = _reset_spy  # type: ignore[method-assign]

    await eng.start()
    try:
        assert eng._leader_maintenance is not None  # Postgres profile spawns the leader maintenance
        coord.leader = True
        await eng._reconcile_graph()  # promotion
        assert eng._registry_runner is not None and eng._registry_runner.running is True
        assert len(promotion_calls) == 1  # the on-promotion recovery ran exactly once
        assert reset_calls == []  # NOT the SQL Server reset_stale_inflight branch
    finally:
        await eng.stop()


# --- BACKLOG #5906: a lease lost after a reload's last leadership read ------------------------------


class _EdgeFlipCoordinator(_FlipCoordinator):
    """A :class:`_FlipCoordinator` with the demotion edge-trigger (ADR 0157 Inc 5): :meth:`demote`
    fires it, as a real coordinator's fence does when this node stops leading."""

    def __init__(self, *, leader: bool = False) -> None:
        super().__init__(leader=leader)
        self._on_demote: Callable[[], None] | None = None

    def set_on_demote(self, callback: Callable[[], None] | None) -> None:
        self._on_demote = callback

    def demote(self) -> None:
        self.leader = False
        if self._on_demote is not None:
            self._on_demote()


class _ReleaseClock(asyncio.Lock):
    """An ``asyncio.Lock`` that records which task released it, and when, on the loop's clock."""

    def __init__(self) -> None:
        super().__init__()
        self.releases: list[tuple[asyncio.Task[Any] | None, float]] = []

    def release(self) -> None:
        self.releases.append((asyncio.current_task(), asyncio.get_running_loop().time()))
        super().release()


@pytest.mark.parametrize("edge", [False, True], ids=["poll", "demote-edge"])
async def test_a_lease_lost_inside_a_reload_is_torn_down_within_the_accepted_bound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, edge: bool
) -> None:
    """BACKLOG #5906: the residual ``Engine._reconcile_graph`` states, which the owner accepted on
    2026-11-30 with a test. A listener the reload binds just before the lease goes is torn down
    within the owner's bound, measured from the reload's lock release. This pins current
    behaviour."""
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    reload_cfg = tmp_path / "cfg2"
    _minimal_graph(reload_cfg, tmp_path, extra_inbound="in2", dirs_of=cfgdir.name)
    coord: _FlipCoordinator = (
        _EdgeFlipCoordinator(leader=True) if edge else _FlipCoordinator(leader=True)
    )
    # The variant's premise: only the edge variant gives the engine an edge to register.
    assert isinstance(coord, _SupportsDemoteHook) is edge
    eng = await Engine.create(
        tmp_path / "bound.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    loop = asyncio.get_running_loop()
    try:
        rr = eng._registry_runner
        assert rr is not None and rr.running and eng._graph_supervisor is not None
        interval = eng._graph_reconcile_interval
        assert 0.1 <= interval <= 1.0
        # A pass that starts the teardown runs a few awaits before it reaches the stop.
        pass_slack = 0.25
        if edge:
            # From here only the edge may wake the supervisor: one forced pass re-arms its wait on a
            # poll that cannot elapse inside this test, so a poll that happens to land soon after
            # the lease goes cannot stand in for the edge.
            reconcile = eng._reconcile_graph
            passed = asyncio.Event()

            async def counted(**kwargs: Any) -> None:
                await reconcile(**kwargs)
                passed.set()

            monkeypatch.setattr(eng, "_reconcile_graph", counted)
            eng._graph_reconcile_interval = 3600.0
            eng._graph_wake.set()
            await asyncio.wait_for(passed.wait(), timeout=5.0)

        stop_calls: list[tuple[float, dict[str, Any]]] = []
        stop_called = asyncio.Event()
        stop_returned = asyncio.Event()
        runner_stop = rr.stop

        async def timed_stop(**kwargs: Any) -> None:
            stop_calls.append((loop.time(), kwargs))
            stop_called.set()
            try:
                await runner_stop(**kwargs)
            finally:
                stop_returned.set()

        monkeypatch.setattr(rr, "stop", timed_stop)
        assert not rr._reload_lock.locked()
        lock = _ReleaseClock()
        monkeypatch.setattr(rr, "_reload_lock", lock)

        torn = asyncio.Event()
        torn_at: list[float] = []
        lost_at: list[float] = []
        source_stop_errors: list[BaseException] = []
        edge_woke: list[bool] = []
        start_inbound = rr._start_inbound_unsafe

        async def bind_then_lose_the_lease(name: str) -> None:
            await start_inbound(name)
            if name != "in2":
                return
            source = rr._sources[name]  # the listener this reload bound
            source_stop = source.stop

            async def timed_source_stop() -> None:
                try:
                    await source_stop()
                except BaseException as exc:  # reported below, not read as a timeout
                    source_stop_errors.append(exc)
                    raise
                finally:
                    torn_at.append(loop.time())
                    torn.set()

            monkeypatch.setattr(source, "stop", timed_source_stop)
            # Step 2 of the reload, past its second leadership read: nothing in it refuses on
            # leadership again.
            lost_at.append(loop.time())
            if isinstance(coord, _EdgeFlipCoordinator):
                coord.demote()
                # Hold the lock until the pass the edge woke is queued behind it. On a broken edge
                # this times out, the reload goes on without it, and the assertion below names it.
                try:
                    await asyncio.wait_for(stop_called.wait(), timeout=2.0)
                    edge_woke.append(True)
                except TimeoutError:
                    edge_woke.append(False)
            else:
                coord.leader = False

        monkeypatch.setattr(rr, "_start_inbound_unsafe", bind_then_lose_the_lease)

        reload_task = asyncio.create_task(rr.reload(load_config(reload_cfg)))
        # Committed, not refused for the lease: the lease went after the reload's last read.
        assert await reload_task == ()
        assert lost_at, "the reload never bound in2, so no lease was lost inside it"
        released = [at for task, at in lock.releases if task is reload_task]
        assert len(released) == 1
        t_release = released[0]
        assert lost_at[0] <= t_release
        assert edge_woke == ([True] if edge else []), (
            "no teardown queued behind the reload within 2s of the demotion edge"
        )

        # The pass: at once on the edge, otherwise within one poll interval of the release.
        try:
            await asyncio.wait_for(stop_called.wait(), timeout=interval + 1.0)
        except TimeoutError:
            pytest.fail("no reconcile pass started the teardown within one interval of the release")
        t_pass, stop_kwargs = stop_calls[0]
        if edge:
            assert t_pass - lost_at[0] <= pass_slack, t_pass - lost_at[0]
        else:
            assert t_pass <= t_release + interval + pass_slack, t_pass - t_release
        # The bounded demotion teardown with the budget _stop_graph passes, not an unbounded stop.
        assert stop_kwargs.get("reason") is TeardownReason.DEMOTE, stop_kwargs
        budget = stop_kwargs.get("budget_seconds")
        assert isinstance(budget, float) and budget > 0.0

        # The owner's bound. It holds here with nothing in flight to quiesce; ``_reconcile_graph``
        # says what a slow quiesce can add.
        deadline = t_release + (0.0 if edge else interval) + budget
        try:
            await asyncio.wait_for(torn.wait(), timeout=max(0.0, deadline - loop.time()) + 0.5)
        except TimeoutError:
            pytest.fail(
                f"the listener the reload bound was not torn down within {deadline - t_release:.2f}s "
                "of the reload releasing its lock"
            )
        assert source_stop_errors == []
        (t_torn,) = torn_at
        # Measured from the release: the teardown waits on the reload's lock, so it cannot be earlier.
        assert t_release <= t_torn <= deadline, (t_torn - t_release, deadline - t_release)
        # The listener stop is the bounded source phase; the phases after it are not bounded, so
        # the graph's final state is read once that teardown has returned, with no bound on it.
        await asyncio.wait_for(stop_returned.wait(), timeout=10.0)
        assert not rr.running and rr._sources == {}
    finally:
        await eng.stop()
