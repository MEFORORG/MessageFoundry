# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Outbound control doors, engine parks and the DEMOTE teardown's destination closes.

* BACKLOG #6780: an outbound start, restart or stop of a name this runner does not hold, or of a
  ``deployed=False`` lane, is answered as that before the #122 log-recovery gate runs. The gate is
  a probe that writes to the log sinks, can clear the halt latch, and pages on a refusal, so asking
  it about a lane that cannot start probed and paged for nothing and hid the ``KeyError`` or
  ``NotDeployedError`` the caller is owed. An operator stop of a ``deployed=False`` lane is the
  operator's, and survives the reload that deploys it.
* BACKLOG #6781: a lane the calendar parked is held by the engine, not by an operator, so its rows
  count as held for a DR release's drain, which no longer waits out its bound on them, and so do
  an undeployed lane's. A DR park of a calendar-parked lane leaves it the calendar's, as
  ``test_dr_running_config_dir`` pins.
* BACKLOG #6782: under DEMOTE, a destination ``aclose()`` that hangs no longer holds the teardown,
  and so the reload lock and the node's re-promotion, past its budget.
* BACKLOG #6783: a reload that parks an ``auto_start=False`` or ``deployed=False`` lane an operator
  had stopped keeps the stop the operator's, so a later reload that flips it back does not resume
  it. A store-fault hold, which an operator start left down, still becomes the engine's park.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, time
from pathlib import Path

import pytest

from messagefoundry.config.models import ActiveWindow, ConnectorType, Schedule
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, Registry, build_outbound_connection
from messagefoundry.pipeline.wiring_runner import (
    NotDeployedError,
    RegistryRunner,
    TeardownReason,
)
from messagefoundry.store import MessageStore


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "doors-and-parks.db")
    yield s
    await s.close()


def _registry(
    tmp_path: Path, *, auto_start: bool = True, with_undeployed: bool = False
) -> Registry:
    reg = Registry()
    spec = ConnectionSpec(
        ConnectorType.FILE, {"directory": str(tmp_path / "out"), "filename": "{MSH-10}.hl7"}
    )
    reg.add_outbound(build_outbound_connection("out", spec, auto_start=auto_start))
    if with_undeployed:
        reg.add_outbound(build_outbound_connection("out_off", spec, deployed=False))
    return reg


async def _runner(store: MessageStore, registry: Registry) -> RegistryRunner:
    rr = RegistryRunner(
        registry, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )
    await rr.start()
    return rr


class _HaltProbe:
    """Stands in for a #122 halt whose log is still unwritable: counts each probe and each page."""

    def __init__(self, runner: RegistryRunner, monkeypatch: pytest.MonkeyPatch) -> None:
        self.probes = 0
        self.pages = 0
        runner._log_write_stopped = True

        def probe() -> bool:
            self.probes += 1
            return False

        def page(name: str) -> None:
            self.pages += 1

        monkeypatch.setattr(runner, "_log_recovery_ok", probe)
        monkeypatch.setattr(runner, "_log_write_refused_restart", page)


# --- BACKLOG #6780 ---------------------------------------------------------------


@pytest.mark.parametrize("door", ["start", "restart"])
async def test_an_unknown_outbound_is_refused_before_the_halt_probe(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: str
) -> None:
    # The restart case passed before #6780 too, through its stop half's own check; it is kept so
    # moving the refusal to the door cannot lose it. The start case is the one #6780 fixed.
    runner = await _runner(store, _registry(tmp_path))
    try:
        halt = _HaltProbe(runner, monkeypatch)
        with pytest.raises(KeyError):
            if door == "start":
                await runner.start_outbound("no_such_outbound")
            else:
                await runner.restart_outbound("no_such_outbound")
        assert (halt.probes, halt.pages) == (0, 0)
    finally:
        runner._log_write_stopped = False
        await runner.stop()


@pytest.mark.parametrize("door", ["start", "restart"])
async def test_an_undeployed_outbound_is_refused_before_the_halt_probe(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: str
) -> None:
    runner = await _runner(store, _registry(tmp_path, with_undeployed=True))
    try:
        assert "out_off" in runner._gate_parked
        halt = _HaltProbe(runner, monkeypatch)
        with pytest.raises(NotDeployedError):
            if door == "start":
                await runner.start_outbound("out_off")
            else:
                await runner.restart_outbound("out_off")
        assert (halt.probes, halt.pages) == (0, 0)
        assert "out_off" in runner._gate_parked  # the engine's park, as it was
    finally:
        runner._log_write_stopped = False
        await runner.stop()


async def test_a_stop_of_an_unknown_outbound_raises_key_error(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    try:
        with pytest.raises(KeyError):
            await runner.stop_outbound("no_such_outbound")
    finally:
        await runner.stop()


# --- BACKLOG #6781 ---------------------------------------------------------------


async def test_a_calendar_park_counts_as_held_by_the_engine(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    try:
        # The scheduler's own park: a stop, then the marker, as _reconcile_schedule writes it.
        await runner.stop_outbound("out")
        runner._schedule_parked.add("out")
        assert "out" in runner.engine_parked_outbounds()
        # An operator stop takes the lane from the calendar, and is not the engine's.
        await runner.stop_outbound("out")
        assert "out" not in runner.engine_parked_outbounds()
    finally:
        await runner.stop()


async def test_a_calendar_park_with_its_window_closed_counts_as_held(
    store: MessageStore, tmp_path: Path
) -> None:
    monday_minute = Schedule(
        windows=[ActiveWindow(days=frozenset({0}), start=time(0, 0), end=time(0, 1))]
    )
    reg = Registry()
    spec = ConnectionSpec(
        ConnectorType.FILE, {"directory": str(tmp_path / "out"), "filename": "{MSH-10}.hl7"}
    )
    reg.add_outbound(build_outbound_connection("out", spec, schedule=monday_minute))
    runner = RegistryRunner(
        reg,
        store,
        poll_interval=0.02,
        egress=EgressSettings(deny_by_default=False),
        schedule_clock=lambda: datetime(2026, 12, 2, 12, 0, tzinfo=UTC),  # a Wednesday
    )
    await runner.start()
    try:
        await asyncio.wait_for(_until(lambda: "out" in runner._schedule_parked), 5)
        assert "out" in runner.engine_parked_outbounds()
    finally:
        await runner.stop()


async def _until(predicate: Callable[[], bool]) -> None:
    while not predicate():
        await asyncio.sleep(0.01)


async def test_a_dr_park_leaves_an_operator_stop_the_operators(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    try:
        await runner.stop_outbound("out")
        runner._dr_park_outbound("out", live=False)
        assert "out" not in runner._gate_parked
    finally:
        await runner.stop()


# --- BACKLOG #6782 ---------------------------------------------------------------


async def test_a_hanging_destination_close_is_bounded_under_demote(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    release = asyncio.Event()
    try:
        connector = runner._destinations["out"]
        real = type(connector).aclose

        async def hanging_aclose(self: object) -> None:
            if self is connector:
                await release.wait()
            await real(self)  # type: ignore[arg-type]

        monkeypatch.setattr(type(connector), "aclose", hanging_aclose)
        await asyncio.wait_for(runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=0.2), 5)
        assert not runner._running
        assert not runner._destinations
        abandoned = set(runner._abandoned_lookup_closes)
        assert len(abandoned) == 1
        assert not any(t.done() for t in abandoned)  # abandoned, not cancelled

        await asyncio.wait_for(runner.stop(), 5)  # SHUTDOWN cancels what the demotion left
        await asyncio.sleep(0)
        assert all(t.cancelled() for t in abandoned)
    finally:
        release.set()
        await runner.stop()


async def test_a_demote_still_closes_a_destination_inside_the_budget(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    connector = runner._destinations["out"]
    real = type(connector).aclose
    closed: list[object] = []

    async def recording_aclose(self: object) -> None:
        await real(self)  # type: ignore[arg-type]
        closed.append(self)

    monkeypatch.setattr(type(connector), "aclose", recording_aclose)
    await asyncio.wait_for(runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=5), 10)
    assert closed == [connector]
    assert not runner._abandoned_lookup_closes


async def test_a_source_phase_that_uses_its_whole_share_leaves_the_closes_their_own_bound(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The source phase may run to its deadline (a listener draining its clients); the closes that
    # follow still get a bound of their own, so a healthy close is not abandoned at once.
    runner = await _runner(store, _registry(tmp_path))
    connector = runner._destinations["out"]
    real = type(connector).aclose
    closed: list[object] = []

    async def slowish_aclose(self: object) -> None:
        await asyncio.sleep(0.05)
        await real(self)  # type: ignore[arg-type]
        closed.append(self)

    async def slow_sources(budget: float) -> None:
        await asyncio.sleep(budget + 0.05)

    monkeypatch.setattr(type(connector), "aclose", slowish_aclose)
    monkeypatch.setattr(runner, "_stop_sources_demote", slow_sources)
    await asyncio.wait_for(runner.stop(reason=TeardownReason.DEMOTE, budget_seconds=1.0), 10)
    assert closed == [connector]
    assert not runner._abandoned_lookup_closes


# --- BACKLOG #6783 ---------------------------------------------------------------


async def test_a_reload_keeps_an_operator_stop_across_auto_start_flips(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _registry(tmp_path))
    try:
        assert runner.outbound_running("out")
        await runner.stop_outbound("out")

        await runner.reload(_registry(tmp_path, auto_start=False))
        assert "out" not in runner._gate_parked
        assert not runner.outbound_running("out")

        await runner.reload(_registry(tmp_path, auto_start=True))
        assert not runner.outbound_running("out")  # the operator's stop stands
        assert runner.outbound_status("out") in ("stopping", "stopped")
    finally:
        await runner.stop()


def _deployed_registry(tmp_path: Path, *, deployed: bool) -> Registry:
    reg = Registry()
    spec = ConnectionSpec(
        ConnectorType.FILE, {"directory": str(tmp_path / "out"), "filename": "{MSH-10}.hl7"}
    )
    reg.add_outbound(build_outbound_connection("out", spec, deployed=deployed))
    return reg


async def test_a_reload_keeps_an_operator_stop_across_deployed_flips(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _deployed_registry(tmp_path, deployed=True))
    try:
        await runner.stop_outbound("out")

        await runner.reload(_deployed_registry(tmp_path, deployed=False))
        assert "out" not in runner._gate_parked

        await runner.reload(_deployed_registry(tmp_path, deployed=True))
        assert not runner.outbound_running("out")  # the operator's stop stands
    finally:
        await runner.stop()


async def test_an_operator_stopped_lane_a_reload_undeploys_counts_as_held(
    store: MessageStore, tmp_path: Path
) -> None:
    # Nobody can start an undeployed lane, so its rows are the engine's to hold for a DR drain.
    runner = await _runner(store, _deployed_registry(tmp_path, deployed=True))
    try:
        await runner.stop_outbound("out")
        await runner.reload(_deployed_registry(tmp_path, deployed=False))
        assert "out" in runner.engine_parked_outbounds()
    finally:
        await runner.stop()


async def test_an_operator_stop_of_an_undeployed_lane_survives_its_deploy(
    store: MessageStore, tmp_path: Path
) -> None:
    runner = await _runner(store, _deployed_registry(tmp_path, deployed=False))
    try:
        await runner.stop_outbound("out")
        await runner.reload(_deployed_registry(tmp_path, deployed=True))
        assert not runner.outbound_running("out")
    finally:
        await runner.stop()


async def test_a_store_fault_held_lane_is_resumed_by_an_auto_start_flip_back(
    store: MessageStore, tmp_path: Path
) -> None:
    # The store-fault hold came from an operator START, so it is not an operator stop to keep.
    runner = await _runner(store, _registry(tmp_path))
    try:
        await runner.stop_outbound("out")
        runner._store_fault_held.add("out")
        await runner.reload(_registry(tmp_path, auto_start=False))
        assert "out" in runner._gate_parked
    finally:
        await runner.stop()
