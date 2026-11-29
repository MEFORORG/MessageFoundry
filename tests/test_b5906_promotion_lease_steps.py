# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A promotion reads the lease before every store step and every bind (BACKLOG #5906).

``Engine._start_graph`` runs a promotion's store steps and then the runner's start, which binds
the listeners. Each awaits, so a node can lose the lease during any of them. Before this, the
bring-up ran every step and bound every listener on such a node, and only the reconcile's read
after the whole start tore it down. Now each step reads the lease first and stops with an ERROR
naming the step, and the runner reads it before and after each bind, releasing a listener that
bound after the loss. A reload's bind reads it the same way, so a lease lost after the reload's
own second read is refused too, and its rollback binds nothing on such a node.

A DR activation reads it before its seed marker as well as before its store recovery and its
takeover hook (the takeover hook is the VIP step).
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import load_config
from messagefoundry.logging_guard import LogSinkEvent
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.dr import DrActivationError
from messagefoundry.pipeline.engine import Engine, PromotionLeaseLostError
from messagefoundry.pipeline.wiring_runner import (
    RegistryRunner,
    RunnerLeaseLostError,
    TeardownReason,
)
from messagefoundry.store import MessageStore
from messagefoundry.transports.file import FileSource
from tests.test_cluster_graph_gating import _FlipCoordinator, _minimal_graph
from tests.test_connection_scheduler import _DeadLogGuard, _LogPageSink
from tests.test_runner_doors_not_running import (
    _IN,
    _abort_kinds,
    _dr_engine,
    _LeaseCoordinator,
    _spy_dr_steps,
)
from tests.test_shard_lane_ownership import _unsharded_registry

_IN_NAME = "in"  # _minimal_graph's inbound

# The promotion's store steps and its bind, in the order _start_graph runs them, each with the
# step name its ERROR line gives.
_STEPS: list[tuple[str, str]] = [
    ("reset_stale_inflight", "the in-flight recovery"),
    ("reload_state_cache", "the state cache re-read"),
    ("dead_letter_missing_destinations", "the missing-destination sweep"),
    ("dead_letter_missing_handlers", "the missing-handler sweep"),
    ("dead_letter_missing_inbounds", "the missing-inbound sweep"),
    ("_reconcile_reference_sync", "the reference-set materialize"),
    ("runner.start", "the graph start"),
]


async def _follower(tmp_path: Path) -> tuple[Engine, _FlipCoordinator]:
    cfgdir = tmp_path / "cfg"
    _minimal_graph(cfgdir, tmp_path)
    coord = _FlipCoordinator(leader=False)
    eng = await Engine.create(
        tmp_path / "promo.db",
        poll_interval=0.05,
        coordinator=coord,
        egress_settings=EgressSettings(deny_by_default=False),
    )
    eng.add_registry(load_config(cfgdir))
    await eng.start()
    assert eng._registry_runner is not None and not eng._registry_runner.running
    # The test drives each promotion itself, so the supervisor's own poll must not race it.
    supervisor = eng._graph_supervisor
    assert supervisor is not None
    eng._graph_stop.set()
    eng._graph_wake.set()
    await asyncio.wait_for(supervisor, timeout=5)
    return eng, coord


def _spy_steps(
    monkeypatch: pytest.MonkeyPatch,
    eng: Engine,
    coord: _FlipCoordinator,
    calls: list[str],
    lose_after: int | None,
) -> None:
    """Record each step; the step at index ``lose_after`` takes the lease away as it runs."""
    runner = eng._registry_runner
    assert runner is not None
    targets: dict[str, tuple[Any, str]] = {
        "reset_stale_inflight": (eng.store, "reset_stale_inflight"),
        "reload_state_cache": (eng.store, "reload_state_cache"),
        "dead_letter_missing_destinations": (eng.store, "dead_letter_missing_destinations"),
        "dead_letter_missing_handlers": (eng.store, "dead_letter_missing_handlers"),
        "dead_letter_missing_inbounds": (eng.store, "dead_letter_missing_inbounds"),
        "_reconcile_reference_sync": (eng, "_reconcile_reference_sync"),
        "runner.start": (runner, "start"),
    }
    # The SQLite store converges nothing while it runs, so the state cache re-read is a step here.
    monkeypatch.setattr(eng.store, "converges_transform_state", False, raising=False)
    for index, (key, _label) in enumerate(_STEPS):
        owner, attr = targets[key]
        original: Callable[..., Awaitable[Any]] = getattr(owner, attr)

        def spy(
            *args: Any, _key: str = key, _i: int = index, _orig: Any = original, **kwargs: Any
        ) -> Awaitable[Any]:
            calls.append(_key)
            if _i == lose_after:
                coord.leader = False
            return _orig(*args, **kwargs)

        monkeypatch.setattr(owner, attr, spy)


@pytest.mark.parametrize("target", range(len(_STEPS)), ids=[k for k, _ in _STEPS])
async def test_a_lease_lost_just_before_a_promotion_step_stops_it_there(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    target: int,
) -> None:
    eng, coord = await _follower(tmp_path)
    try:
        calls: list[str] = []
        _spy_steps(monkeypatch, eng, coord, calls, lose_after=target - 1 if target else None)
        coord.leader = target != 0  # lost before the first step, or during the one before target
        caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.engine")
        with pytest.raises(PromotionLeaseLostError) as ei:
            await eng._start_graph()
        assert ei.value.step == _STEPS[target][1]
        assert calls == [key for key, _ in _STEPS[:target]]  # the step and every later one skipped
        runner = eng._registry_runner
        assert runner is not None and not runner.running and runner._sources == {}
        errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
        assert any(
            f"promotion stopped before {_STEPS[target][1]}" in m and "is_leader=False" in m
            for m in errors
        ), errors
    finally:
        monkeypatch.undo()
        await eng.stop()


async def test_the_negative_control_a_held_lease_runs_every_promotion_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, coord = await _follower(tmp_path)
    try:
        calls: list[str] = []
        _spy_steps(monkeypatch, eng, coord, calls, lose_after=None)
        coord.leader = True
        await eng._start_graph()
        assert calls == [key for key, _ in _STEPS]
        assert eng._registry_runner is not None and eng._registry_runner.running
    finally:
        monkeypatch.undo()
        await eng.stop()


async def test_the_reconcile_takes_a_promotion_stopped_by_the_lease_and_leaves_the_graph_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The supervisor's reconcile does not raise on the refusal, so it does not log it a second
    time as a failed reconcile, and the graph stays down for the next promotion to bring up."""
    eng, coord = await _follower(tmp_path)
    try:
        calls: list[str] = []
        _spy_steps(monkeypatch, eng, coord, calls, lose_after=2)
        coord.leader = True
        await eng._reconcile_graph()
        runner = eng._registry_runner
        assert runner is not None and not runner.running and runner._sources == {}
        assert "dead_letter_missing_handlers" not in calls
        # Re-promoted, the next reconcile runs the whole bring-up.
        coord.leader = True
        calls.clear()
        monkeypatch.undo()
        await eng._reconcile_graph()
        assert runner.running and _IN_NAME in runner._sources
    finally:
        monkeypatch.undo()
        await eng.stop()


# --- the runner's bind: read before and after each bind -------------------------------------------


@pytest.fixture
async def store(tmp_path: Path):
    s = await MessageStore.open(tmp_path / "bind.db")
    yield s
    await s.close()


def _runner(
    store: MessageStore,
    tmp_path: Path,
    coordinator: _LeaseCoordinator,
    alert_sink: _LogPageSink | None = None,
) -> RegistryRunner:
    return RegistryRunner(
        _unsharded_registry(tmp_path),
        store,
        claim_mode="pooled",
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        coordinator=coordinator,
        alert_sink=alert_sink,
    )


def _spy_source(
    monkeypatch: pytest.MonkeyPatch,
    coordinator: _LeaseCoordinator,
    *,
    lose_in: str | None,
    events: list[str],
) -> None:
    """Record the file source's startup validation, bind and stop; ``lose_in`` names the one that
    takes the lease away as it runs ("validate", just before the bind, or "start", during it)."""
    validate, start, stop = FileSource.validate_startup, FileSource.start, FileSource.stop

    async def spy_validate(self: FileSource) -> None:
        events.append("validate")
        await validate(self)
        if lose_in == "validate":
            coordinator.leader = False

    async def spy_start(self: FileSource, *args: Any, **kwargs: Any) -> None:
        events.append("start")
        await start(self, *args, **kwargs)
        if lose_in == "start":
            coordinator.leader = False

    async def spy_stop(self: FileSource) -> None:
        events.append("stop")
        await stop(self)

    monkeypatch.setattr(FileSource, "validate_startup", spy_validate)
    monkeypatch.setattr(FileSource, "start", spy_start)
    monkeypatch.setattr(FileSource, "stop", spy_stop)


async def test_a_lease_lost_just_before_the_bind_binds_nothing_and_leaves_the_demotion_teardown(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    events: list[str] = []
    _spy_source(monkeypatch, coordinator, lose_in="validate", events=events)
    caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner")
    try:
        with pytest.raises(RunnerLeaseLostError) as ei:
            await runner.start()
        assert ei.value.name == _IN
        assert "start" not in events  # the bind did not run
        assert not runner.running and runner._sources == {}
        # What the start built is left for the bounded DEMOTE teardown, not unwound here with
        # the unbounded SHUTDOWN one (ADR 0157 C6).
        assert runner.has_residual_state
        assert ("inbound", _IN) not in runner._failed  # not one connection's failed start
        messages = [r.getMessage() for r in caplog.records]
        assert any("bind refused" in m and "is_leader=False" in m for m in messages)
        assert not any("wiring start failed" in m for m in messages)  # not logged as a fault
        await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=2.0)
        assert not runner.has_residual_state
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_a_listener_bound_after_the_lease_was_lost_is_released(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    events: list[str] = []
    _spy_source(monkeypatch, coordinator, lose_in="start", events=events)
    caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner")
    try:
        with pytest.raises(RunnerLeaseLostError):
            await runner.start()
        assert events[:3] == ["validate", "start", "stop"]  # bound, then released at once
        assert not runner.running and runner._sources == {}
        assert any(
            "lease lost during the bind" in r.getMessage() and "released" in r.getMessage()
            for r in caplog.records
        )
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_the_negative_control_a_held_lease_binds_and_keeps_the_listener(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    events: list[str] = []
    _spy_source(monkeypatch, coordinator, lose_in=None, events=events)
    try:
        await runner.start()
        assert events == ["validate", "start"] and runner.running and _IN in runner._sources
    finally:
        monkeypatch.undo()
        await runner.stop()


@pytest.mark.parametrize("lose_in", ["validate", "start"])
async def test_a_lease_lost_after_the_reloads_second_read_is_refused_at_its_bind(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    lose_in: str,
) -> None:
    """The reload's own reads both pass; the lease is lost during its listener restart. The bind
    refuses or releases, the reload rolls back, and the rollback rebinds none of the previous
    graph's listeners on such a node."""
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    await runner.start()
    try:
        assert runner.running and _IN in runner._sources
        events: list[str] = []
        _spy_source(monkeypatch, coordinator, lose_in=lose_in, events=events)
        caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner")
        with pytest.raises(RunnerLeaseLostError):
            await runner.reload(_unsharded_registry(tmp_path))
        assert runner._sources == {}  # nothing left bound, the rollback included
        assert events.count("start") == (1 if lose_in == "start" else 0)
        assert any("left unbound" in r.getMessage() for r in caplog.records)
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_a_listener_whose_release_fails_stays_registered_for_the_teardown(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Dropped, a listener whose stop raised would stay bound with nothing holding it."""
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    start, stop = FileSource.start, FileSource.stop
    failed: list[bool] = []

    async def losing_start(self: FileSource, *args: Any, **kwargs: Any) -> None:
        await start(self, *args, **kwargs)
        coordinator.leader = False

    async def failing_stop(self: FileSource) -> None:
        if not failed:
            failed.append(True)
            raise OSError("planted stop failure")
        await stop(self)

    monkeypatch.setattr(FileSource, "start", losing_start)
    monkeypatch.setattr(FileSource, "stop", failing_stop)
    try:
        with pytest.raises(RunnerLeaseLostError) as ei:
            await runner.start()
        assert "could not be released" in str(ei.value)
        assert _IN in runner._sources  # still reachable
        await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=2.0)
        assert runner._sources == {} and not runner.has_residual_state
    finally:
        monkeypatch.undo()
        await runner.stop()


def _losing_start_failing_stop(
    monkeypatch: pytest.MonkeyPatch, coordinator: _LeaseCoordinator, failures: int
) -> list[str]:
    """The bind takes the lease away; the first ``failures`` stops after that raise."""
    start, stop = FileSource.start, FileSource.stop
    stops: list[str] = []

    async def losing_start(self: FileSource, *args: Any, **kwargs: Any) -> None:
        await start(self, *args, **kwargs)
        coordinator.leader = False

    async def failing_stop(self: FileSource) -> None:
        if not coordinator.leader and stops.count("failed") < failures:
            stops.append("failed")
            raise OSError("planted stop failure")
        stops.append("stopped")
        await stop(self)

    monkeypatch.setattr(FileSource, "start", losing_start)
    monkeypatch.setattr(FileSource, "stop", failing_stop)
    return stops


async def test_a_reload_rollback_whose_stop_fails_again_keeps_the_unreleased_listener(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """The release after the bind fails, and so does the rollback's stop of it. Red before the
    fix: the rollback popped the listener before its stop raised and dropped it, so it stayed
    bound with nothing holding it, and the rollback logged it as left unbound."""
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    await runner.start()
    try:
        stops = _losing_start_failing_stop(monkeypatch, coordinator, failures=2)
        caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner")
        with pytest.raises(RunnerLeaseLostError):
            await runner.reload(_unsharded_registry(tmp_path))
        assert stops == ["stopped", "failed", "failed"]  # the quiesce, the release, the rollback
        assert _IN in runner._sources  # still reachable by a teardown
        assert not any("left unbound" in r.getMessage() for r in caplog.records)
        await runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=2.0)
        assert stops[-1] == "stopped" and runner._sources == {}
        assert not runner.has_residual_state
    finally:
        monkeypatch.undo()
        await runner.stop()


@pytest.mark.parametrize("failures", [1, 2], ids=["retry-releases", "retry-fails"])
async def test_an_unreleased_listener_passes_the_log_halt_gate(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failures: int
) -> None:
    """#122: a restart on a graph whose log is unwritable binds, the lease is lost and the release
    fails. The gate every other rebind passes still refuses it: the inbound stays marked halted,
    the refusal pages and its stop is tried again. Red before the fix: the listener stayed
    registered and serving with no mark and no page."""
    coordinator = _LeaseCoordinator()
    sink = _LogPageSink()
    runner = _runner(store, tmp_path, coordinator, alert_sink=sink)
    await runner.start()
    guard = _DeadLogGuard()
    try:
        monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: guard)
        await runner._respond_to_log_sink_event(
            LogSinkEvent(sink="file", stage="unwritable", reason="disk full", stop_requested=True)
        )
        assert _IN not in runner._sources  # the halt unbound it
        sink.pages.clear()
        stops = _losing_start_failing_stop(monkeypatch, coordinator, failures=failures)
        with pytest.raises(RunnerLeaseLostError):
            await runner.start_inbound(_IN)
        assert _IN in runner._log_halted
        assert any("refused to restart connection" in p for p in sink.pages)
        assert stops[:2] == ["failed", "stopped" if failures == 1 else "failed"]
        assert (_IN in runner._sources) is (failures == 2)  # kept for the teardown if it failed
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_a_start_refused_at_a_bind_into_an_unwritable_log_unbinds_its_listeners(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The start's own #122 gate runs on its lease branch too, so the listener whose release
    failed does not stay up into a dead log until the demotion teardown."""
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator, alert_sink=_LogPageSink())
    guard = _DeadLogGuard()
    monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: guard)
    stops = _losing_start_failing_stop(monkeypatch, coordinator, failures=1)
    try:
        with pytest.raises(RunnerLeaseLostError):
            await runner.start()
        assert stops == ["failed", "stopped"]  # the release, then the gate's unbind
        assert runner._sources == {}
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_an_engine_restart_refused_at_the_bind_records_no_failed_start(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An alert rule's restart passes the door while the node leads; the lease is lost during
    its stop half, and the bind refuses. That is not a failed start to record and page."""
    coordinator = _LeaseCoordinator()
    runner = _runner(store, tmp_path, coordinator)
    await runner.start()
    stop = FileSource.stop

    async def losing_stop(self: FileSource) -> None:
        await stop(self)
        coordinator.leader = False

    try:
        monkeypatch.setattr(FileSource, "stop", losing_stop)
        with pytest.raises(RunnerLeaseLostError):
            await runner.restart_inbound(_IN, operator=False)
        assert _IN not in runner._sources
        assert ("inbound", _IN) not in runner._failed
    finally:
        monkeypatch.undo()
        await runner.stop()


async def test_the_reconcile_tears_down_a_start_refused_at_a_bind(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, coord = await _follower(tmp_path)
    try:
        validate = FileSource.validate_startup

        async def losing_validate(self: FileSource) -> None:
            await validate(self)
            coord.leader = False

        monkeypatch.setattr(FileSource, "validate_startup", losing_validate)
        coord.leader = True
        await eng._reconcile_graph()  # no raise: the refusal is the lease's, not a fault
        runner = eng._registry_runner
        assert runner is not None and not runner.running
        assert not runner.has_residual_state  # the demotion teardown took what the start built
    finally:
        monkeypatch.undo()
        await eng.stop()


async def test_the_reconcile_tears_down_a_refused_start_even_with_the_lease_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lost during the bind and back during the release: the reconcile reads a leader again, and
    still tears down what the refused start built, rather than leave it for the next start."""
    eng, coord = await _follower(tmp_path)
    try:
        start, stop = FileSource.start, FileSource.stop
        stopped: list[bool] = []

        async def losing_start(self: FileSource, *args: Any, **kwargs: Any) -> None:
            await start(self, *args, **kwargs)
            coord.leader = False

        async def regaining_stop(self: FileSource) -> None:
            await stop(self)
            stopped.append(True)
            coord.leader = True

        monkeypatch.setattr(FileSource, "start", losing_start)
        monkeypatch.setattr(FileSource, "stop", regaining_stop)
        coord.leader = True
        await eng._reconcile_graph()
        runner = eng._registry_runner
        assert runner is not None and stopped and coord.leader  # the lease is back
        assert not runner.running and not runner.has_residual_state
    finally:
        monkeypatch.undo()
        await eng.stop()


# --- the DR activation: read before the seed marker too ------------------------------------------


async def test_a_dr_lease_lost_during_the_store_recovery_aborts_before_the_seed_marker(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    engine = _dr_engine(store, tmp_path)
    try:
        coordinator = engine.dr_coordinator
        assert coordinator is not None
        calls: list[str] = []
        _spy_dr_steps(monkeypatch, store, coordinator, calls)
        runner = SimpleNamespace(lease_lost=False)
        monkeypatch.setattr(engine, "_registry_runner", runner)

        async def reset(**_kwargs: Any) -> None:
            calls.append("reset_stale_inflight")
            runner.lease_lost = True

        async def marker(*_args: Any, **_kwargs: Any) -> int:
            calls.append("seed_marker")
            return 1

        monkeypatch.setattr(store, "reset_stale_inflight", reset)
        monkeypatch.setattr(coordinator, "_record_seed_marker", marker)
        monkeypatch.setattr(coordinator, "_owned_lanes", None)  # no graph to scope the reset by
        caplog.set_level(logging.ERROR, logger="messagefoundry.pipeline.dr")
        with pytest.raises(DrActivationError) as ei:
            await coordinator.activate(actor="op")
        assert ei.value.kind == "lease"
        assert calls == ["verify_seed", "reset_stale_inflight"]  # no marker, no hook
        assert "the seed marker was not written" in str(ei.value)
        assert await _abort_kinds(store) == ["lease"]
        assert any("stopped before the seed marker" in r.getMessage() for r in caplog.records)
    finally:
        monkeypatch.undo()
        await engine.stop()
