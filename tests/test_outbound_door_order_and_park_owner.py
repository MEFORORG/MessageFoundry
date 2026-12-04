# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Who owns an outbound lane's down state, read at the operator doors and at a reload.

BACKLOG #6780: ``start_outbound`` asked the #122 log-recovery gate before anything had checked that
the name is a declared, deployed outbound. That gate is not a predicate: it re-validates the dead
sinks by writing, clears the process-wide latch when they answer, and pages when they do not. So a
start of an unknown or a ``deployed=False`` outbound during a halt probed the log and either cleared
the latch or paged a false "refused to restart" and returned quietly, and the ``KeyError`` or
:class:`NotDeployedError` the door owes was never raised. The door now refuses those first.

BACKLOG #6783: a reload that met an operator-stopped outbound whose ``auto_start`` was off, or that
was no longer deployed, recorded the operator's pause as an engine park. A later reload that turned
the flag back on then lifted it, so the stop an operator made was undone by a config edit. A reload
never undoes an operator action, so the pause stays the operator's.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from messagefoundry.config.models import ConnectorType, Priority
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import ConnectionSpec, Registry, build_outbound_connection
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import NotDeployedError, RegistryRunner
from messagefoundry.store import MessageStore

_OUT = "OB_TEST_ADT"


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "doors.db")
    yield s
    await s.close()


def _registry(tmp_path: Path, *, deployed: bool = True, auto_start: bool = True) -> Registry:
    reg = Registry()
    reg.add_outbound(
        build_outbound_connection(
            _OUT,
            ConnectionSpec(
                ConnectorType.FILE, {"directory": str(tmp_path), "filename": "{MSH-10}.hl7"}
            ),
            deployed=deployed,
            auto_start=auto_start,
        )
    )
    return reg


def _runner(reg: Registry, store: MessageStore) -> RegistryRunner:
    return RegistryRunner(
        reg, store, poll_interval=0.02, egress=EgressSettings(deny_by_default=False)
    )


async def _quiesced(runner: RegistryRunner) -> None:
    while not runner.outbound_quiesced(_OUT):
        await asyncio.sleep(0.01)


class _CountingDeadGuard:
    """A log guard whose sinks stay dead, counting each re-validation write the gate makes."""

    def __init__(self) -> None:
        self.revalidations = 0

    def revalidate(self) -> bool:
        self.revalidations += 1
        return False

    def status(self) -> list[object]:
        return []

    def clear_escalation(self, _callback: object) -> None:
        return None


# --- BACKLOG #6780 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [(_OUT, NotDeployedError), ("OB_NOT_DECLARED", KeyError)],
    ids=["not-deployed", "unknown"],
)
async def test_a_start_the_door_must_refuse_neither_probes_the_log_nor_returns_quietly(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    name: str,
    expected: type[Exception],
) -> None:
    """Red before #6780: the gate ran first, wrote to the dead sinks, paged, and returned, so the
    start raised nothing and the caller read a refused start as a start."""
    runner = _runner(_registry(tmp_path, deployed=False), store)
    await runner.start()
    try:
        guard = _CountingDeadGuard()
        monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: guard)
        runner._log_write_stopped = True  # a #122 halt is in force
        with pytest.raises(expected):
            await runner.start_outbound(name)
        assert guard.revalidations == 0, "the door probed the log for a start it must refuse"
        assert runner._log_write_stopped, "the door cleared the process-wide halt latch"
    finally:
        await runner.stop()


async def test_a_restart_of_a_not_deployed_outbound_is_refused_before_the_gate(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The same order at the restart door: refused before its stop half and before the gate."""
    runner = _runner(_registry(tmp_path, deployed=False), store)
    await runner.start()
    try:
        assert _OUT in runner._gate_parked  # control: the deployed gate parked it
        guard = _CountingDeadGuard()
        monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: guard)
        runner._log_write_stopped = True
        with pytest.raises(NotDeployedError):
            await runner.restart_outbound(_OUT)
        assert guard.revalidations == 0
        assert _OUT in runner._gate_parked  # the stop half never ran, so the park is the engine's
    finally:
        await runner.stop()


async def test_a_deployed_outbound_still_asks_the_gate(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: a declared, deployed outbound still reaches the gate, which refuses it while
    the log is dead and leaves it paused."""
    runner = _runner(_registry(tmp_path), store)
    await runner.start()
    try:
        await runner.stop_outbound(_OUT)
        guard = _CountingDeadGuard()
        monkeypatch.setattr(wiring_runner, "active_log_guard", lambda: guard)
        runner._log_write_stopped = True
        await runner.start_outbound(_OUT)
        assert guard.revalidations == 1
        assert not runner.outbound_running(_OUT)
    finally:
        await runner.stop()


async def test_a_stop_of_an_unknown_outbound_is_a_key_error(
    store: MessageStore, tmp_path: Path
) -> None:
    """On a passive DR box the DR check read an unknown name as a deployed outbound and answered it
    parked. Red before #6780: DrParkedError."""
    runner = _runner(_registry(tmp_path), store)
    await runner.start()
    try:
        runner._dr_standby = Priority.CRITICAL  # passive: a standby threshold and no run one
        assert runner._dr_passive  # control
        with pytest.raises(KeyError):
            await runner.stop_outbound("OB_NOT_DECLARED")
    finally:
        runner._dr_standby = None
        await runner.stop()


async def test_an_operator_stopped_lane_set_not_deployed_still_counts_as_held(
    store: MessageStore, tmp_path: Path
) -> None:
    """A not-deployed lane's rows cannot deliver whoever paused it, so a DR release's drain counts
    them as held even though #6783 leaves the operator's stop unmarked."""
    runner = _runner(_registry(tmp_path), store)
    await runner.start()
    try:
        await runner.stop_outbound(_OUT)
        assert _OUT not in runner.engine_parked_outbounds()  # control: an operator pause
        await runner.reload(_registry(tmp_path, deployed=False))
        assert _OUT not in runner._gate_parked
        assert _OUT in runner.engine_parked_outbounds()
    finally:
        await runner.stop()


# --- BACKLOG #6783 ---------------------------------------------------------------------------


@pytest.mark.parametrize("flag", ["auto_start", "deployed"])
async def test_a_reload_that_parks_an_operator_stopped_lane_does_not_take_the_stop_over(
    store: MessageStore, tmp_path: Path, flag: str
) -> None:
    """Red before #6783: the parking reload added the lane to ``_gate_parked``, so the reload that
    turned the flag back on resumed a lane the operator had stopped."""
    runner = _runner(_registry(tmp_path), store)
    await runner.start()
    try:
        await runner.stop_outbound(_OUT)
        await asyncio.wait_for(_quiesced(runner), 5)  # the stop is cooperative
        off = {flag: False}
        await runner.reload(_registry(tmp_path, **off))
        assert not runner.outbound_running(_OUT)
        assert _OUT not in runner._gate_parked
        await runner.reload(_registry(tmp_path))
        assert not runner.outbound_running(_OUT), "a reload undid the operator's stop"
        assert runner.outbound_status(_OUT) == "stopped"
        await runner.start_outbound(_OUT)  # the operator's own start still brings it up
        assert runner.outbound_running(_OUT)
    finally:
        await runner.stop()


@pytest.mark.parametrize("flag", ["auto_start", "deployed"])
async def test_a_lane_the_engine_parked_still_comes_back_when_the_flag_does(
    store: MessageStore, tmp_path: Path, flag: str
) -> None:
    """The control: a lane the engine parked at boot, with no operator stop, is resumed by the reload
    that turns the flag back on, as before."""
    runner = _runner(_registry(tmp_path, **{flag: False}), store)
    await runner.start()
    try:
        assert not runner.outbound_running(_OUT)
        assert _OUT in runner._gate_parked
        await runner.reload(_registry(tmp_path))
        assert runner.outbound_running(_OUT)
    finally:
        await runner.stop()
