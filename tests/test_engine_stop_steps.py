# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8190: every Engine.stop step runs under its own guard.

A step that raises or is cancelled must not skip the steps after it, the store's close above all,
and a CancelledError a step leaked from a task of its own must not read as a cancel of the stop.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import engine as engine_module
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner

#: Bounds every wait in the tests below, so a stop that hangs fails its test, not the run.
_HANG_SECONDS = 10.0


class _Step:
    """A stand-in runner whose stop records that it ran, then does what it was told to."""

    def __init__(self, ran: list[str], name: str, outcome: BaseException | None = None) -> None:
        self._ran, self._name, self._outcome = ran, name, outcome

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        if self._outcome is not None:
            raise self._outcome


async def _leak_a_child_cancel() -> None:
    """Cancel a child task of our own and let its CancelledError out; nobody cancelled us."""
    child = asyncio.ensure_future(asyncio.Event().wait())
    await asyncio.sleep(0)
    child.cancel()
    await child


class _LeaksAChildCancel(_Step):
    """A stop whose own child task was cancelled, and which lets that CancelledError out."""

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        await _leak_a_child_cancel()


class _Hangs(_Step):
    """A stop that waits until the stop is cancelled."""

    def __init__(self, ran: list[str], name: str, entered: asyncio.Event) -> None:
        super().__init__(ran, name)
        self._entered = entered

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        self._entered.set()
        await asyncio.Event().wait()


async def _engine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Engine, list[bool]]:
    eng = await Engine.create(
        tmp_path / "stop.db", egress_settings=EgressSettings(deny_by_default=False)
    )
    closed: list[bool] = []
    real_close = eng.store.close

    async def _close() -> None:
        closed.append(True)
        await real_close()

    monkeypatch.setattr(eng.store, "close", _close)
    return eng, closed


async def _close_if_left_open(eng: Engine, closed: list[bool]) -> None:
    """A failing test, or a stop that ended before the close, must not leave the store's worker
    thread holding the process open, or the engine's Transit pool lease raised."""
    if not closed:
        await eng.store.close()
    await eng.release_transit_pools(0.0)


def _wire(eng: Engine, first: _Step, ran: list[str]) -> None:
    """``first`` as the backup runner, the earliest step a test can stand in for without the
    graph, then recorders at a middle step and at the intake monitor."""
    eng._backup_runner = first  # type: ignore[assignment]
    eng._update_check_runner = _Step(ran, "update check")  # type: ignore[assignment]
    eng._intake_monitor = _Step(ran, "intake monitor")  # type: ignore[assignment]


async def test_an_early_step_that_raises_does_not_skip_the_later_steps_or_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("synthetic backup stop fault")), ran)
    try:
        with pytest.raises(RuntimeError, match="synthetic backup stop fault"):
            await eng.stop()
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


async def test_an_intake_monitor_stop_that_raises_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The monitor's stop was guarded only against a cancel, so any other error skipped the
    alert-state drain and the store's close."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    eng._intake_monitor = _Step(ran, "intake monitor", ValueError("synthetic monitor fault"))  # type: ignore[assignment]
    drained: list[float] = []

    class _Sink:
        async def drain_state(self, timeout: float) -> None:
            drained.append(timeout)

    eng._alert_sink = _Sink()  # type: ignore[assignment]
    try:
        with pytest.raises(ValueError, match="synthetic monitor fault"):
            await eng.stop()
        assert ran == ["intake monitor"]
        assert len(drained) == 1, "the alert-state drain still ran"
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_cancel_of_the_stop_in_an_early_step_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The cancel is held while the later steps and the close run, then raised."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _Hangs(ran, "backup", entered), ran)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), 10)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await stopping
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("where", ["early", "monitor", "late"])
async def test_a_cancel_a_step_leaked_from_its_own_child_is_not_a_cancel_of_the_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, where: str
) -> None:
    """Nobody cancelled the stop, so it must not end in CancelledError: its caller would read
    that as its own cancel. It is a step failure, raised once the store has closed."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup"), ran)
    if where == "early":
        eng._backup_runner = _LeaksAChildCancel(ran, "backup")  # type: ignore[assignment]
    elif where == "monitor":
        eng._intake_monitor = _LeaksAChildCancel(ran, "intake monitor")  # type: ignore[assignment]
    else:

        async def _leaks(_timeout: float) -> None:
            ran.append("config write drain")
            await _leak_a_child_cancel()

        monkeypatch.setattr(eng, "drain_config_writes", _leaks)
    try:
        with pytest.raises(RuntimeError, match="ended cancelled") as raised:
            await eng.stop()
        assert isinstance(raised.value.__cause__, asyncio.CancelledError)
        assert closed == [True]
        assert "intake monitor" in ran, "the steps after the leak still ran"
        task = asyncio.current_task()
        assert task is not None and task.cancelling() == 0
    finally:
        await _close_if_left_open(eng, closed)


async def test_the_first_failure_is_raised_and_a_later_one_is_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("first fault")), ran)
    eng._update_check_runner = _Step(ran, "update check", RuntimeError("second fault"))  # type: ignore[assignment]
    try:
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(RuntimeError, match="first fault"),
        ):
            await eng.stop()
        assert closed == [True]
        later = [r for r in caplog.records if "raised in its place" in r.getMessage()]
        assert len(later) == 1
        assert "second fault" in later[0].getMessage()
        assert "'update check runner'" in later[0].getMessage(), "the step that raised it"
    finally:
        await _close_if_left_open(eng, closed)


async def test_an_exit_after_an_ordinary_failure_is_what_the_stop_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A SystemExit or KeyboardInterrupt is never dropped for an earlier ordinary error."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("first fault")), ran)
    eng._update_check_runner = _Step(ran, "update check", SystemExit(3))  # type: ignore[assignment]
    try:
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(SystemExit),
        ):
            await eng.stop()
        assert closed == [True]
        [logged] = [r for r in caplog.records if "first fault" in r.getMessage()]
        assert "'backup runner'" in logged.getMessage(), "named by the step that raised it"
    finally:
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("how", ["raises", "cancelled"])
async def test_a_failed_graph_stop_ends_the_stop_before_the_later_steps_and_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, how: str
) -> None:
    """The registry runner's stop raises before it cancels the drain side, so its listener may
    still be live (ADR 0157 Amendment B). The gate's release, the coordinator's deregistration and
    the store's close must not run under it. A step before it that failed still let it run."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", ValueError("early fault")), ran)
    if how == "raises":
        eng._registry_runner = _Step(ran, "registry", RuntimeError("graph stop fault"))  # type: ignore[assignment]
        stopping = asyncio.ensure_future(eng.stop())
    else:
        entered = asyncio.Event()
        eng._registry_runner = _Hangs(ran, "registry", entered)  # type: ignore[assignment]
        stopping = asyncio.ensure_future(eng.stop())
        await asyncio.wait_for(entered.wait(), 10)
        stopping.cancel()
    try:
        # The graph stop's own failure is what the stop raises: the earlier one is only logged.
        expected: type[BaseException] = RuntimeError if how == "raises" else asyncio.CancelledError
        with pytest.raises(expected):
            await stopping
        assert ran == ["backup", "update check", "registry"]
        assert closed == []
        assert not eng._store_close_reached
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_cancel_the_caller_took_before_the_stop_is_not_raised_by_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A caller that caught its own cancel and goes on to stop the engine must not have the stop
    raise that cancel again: the count is read at the stop's entry."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup"), ran)

    async def _caller() -> None:
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await eng.stop()

    caller = asyncio.ensure_future(_caller())
    try:
        await asyncio.sleep(0)
        caller.cancel()
        await caller  # the stop returned, so the caller ended normally
        assert closed == [True]
        assert ran == ["backup", "update check", "intake monitor"]
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_stop_coroutine_closed_mid_step_runs_no_further_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A stop coroutine closed while suspended in a step (GeneratorExit) is not kept running by the
    guard, and the failure it held is logged rather than lost."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("held fault")), ran)
    eng._update_check_runner = _Hangs(ran, "update check", asyncio.Event())  # type: ignore[assignment]
    stop = eng.stop()
    try:
        stop.send(None)  # runs until the update check suspends
        with caplog.at_level(logging.ERROR, logger=engine_module.__name__):
            stop.close()
        assert ran == ["backup", "update check"]
        assert closed == []
        assert any("held fault" in r.getMessage() for r in caplog.records)
    finally:
        await _close_if_left_open(eng, closed)


class _Inbound:
    """An inbound whose stop either ends at once or never ends on its own (``wedged``)."""

    def __init__(self, events: list[str], *, wedged: bool) -> None:
        self._events, self._wedged = events, wedged

    async def stop(self) -> None:
        self._events.append("inbound stop")
        if not self._wedged:
            return
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            self._events.append("inbound stop cut")
            raise


def _graph(events: list[str], inbound: str | None) -> RegistryRunner:
    """A real registry runner, with one inbound that stops ``"promptly"`` or is ``"wedged"``."""
    runner = RegistryRunner(Registry(), store=None, egress=EgressSettings(deny_by_default=False))  # type: ignore[arg-type]
    if inbound is not None:
        runner._sources["IB_X"] = _Inbound(events, wedged=inbound == "wedged")  # type: ignore[assignment]
    return runner


async def test_a_cancel_held_from_an_early_step_does_not_wait_out_a_wedged_graph_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """origin/main left at once on a cancel in an early step. Held instead, it must not leave the
    graph stop to wait out an inbound stop that never ends: the graph stop is cut at its bound,
    and the barrier ends the stop there, before the close, since a listener may still be live."""
    monkeypatch.setattr(engine_module, "_CANCELLED_GRAPH_STOP_GRACE_SECONDS", 0.05)
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _Hangs(ran, "backup", entered), ran)
    eng._registry_runner = _graph(ran, "wedged")
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _HANG_SECONDS)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await asyncio.wait_for(stopping, _HANG_SECONDS)
        assert ran == ["backup", "update check", "inbound stop", "inbound stop cut"]
        assert closed == []
        assert not eng._store_close_reached
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_cancel_held_from_an_early_step_still_closes_the_store_once_the_graph_stops(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An inbound that stops within the bound leaves no live source, so the graph tears down whole
    and the store still closes before the held cancel is raised."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _Hangs(ran, "backup", entered), ran)
    eng._registry_runner = _graph(ran, "promptly")
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _HANG_SECONDS)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await asyncio.wait_for(stopping, _HANG_SECONDS)
        assert ran == ["backup", "update check", "inbound stop", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_timeout_around_the_stop_still_reads_as_a_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The bounded graph stop leaves the stopping task's cancel count as it found it, so an
    asyncio.timeout around the stop still turns its own cancel into TimeoutError."""
    monkeypatch.setattr(engine_module, "_CANCELLED_GRAPH_STOP_GRACE_SECONDS", 0.05)
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Hangs(ran, "backup", asyncio.Event()), ran)
    eng._registry_runner = _graph(ran, "wedged")

    async def _caller() -> int:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.05):
                await eng.stop()
        task = asyncio.current_task()
        assert task is not None
        return task.cancelling()

    try:
        assert await asyncio.wait_for(_caller(), _HANG_SECONDS) == 0
        assert "inbound stop cut" in ran
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_cancel_held_from_an_early_step_still_closes_the_store_with_no_live_inbound(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no inbound left to stop, the graph stop runs as an uncancelled one does, and the
    store still closes before the held cancel is raised."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _Hangs(ran, "backup", entered), ran)
    eng._registry_runner = _graph(ran, None)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _HANG_SECONDS)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await asyncio.wait_for(stopping, _HANG_SECONDS)
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


class _Suspends(_Step):
    """A stop that suspends once, and either lets a CancelledError delivered there out or
    swallows it, as a step that catches CancelledError without uncancel() does."""

    def __init__(self, ran: list[str], name: str, *, swallows: bool) -> None:
        super().__init__(ran, name)
        self._swallows = swallows

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        try:
            await asyncio.sleep(0)
        except asyncio.CancelledError:
            if not self._swallows:
                raise


class _CancelsTheStop(_Step):
    """A stop that cancels the stopping task and returns without suspending, so the cancel is
    requested during the stop and delivered in a later step."""

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested during the stop")


@pytest.mark.parametrize("swallows", [False, True], ids=["lets_it_out", "swallows_it"])
async def test_a_cancel_requested_before_the_stop_is_raised_by_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, swallows: bool
) -> None:
    """A cancel requested before stop() and delivered inside a step is still a cancel of the stop:
    not a step failure, and not lost when the step swallows it. The store closes first."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Suspends(ran, "backup", swallows=swallows), ran)

    async def _caller() -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested before the stop")
        await eng.stop()

    caller = asyncio.ensure_future(_caller())
    try:
        with pytest.raises(asyncio.CancelledError, match="requested before the stop"):
            await asyncio.wait_for(caller, _HANG_SECONDS)
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("swallows", [False, True], ids=["lets_it_out", "swallows_it"])
async def test_a_cancel_requested_during_the_stop_and_delivered_in_a_later_step_is_raised(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    swallows: bool,
) -> None:
    """The step that took delivery is not the step during which the cancel was requested, and the
    cancel is still the stop's: not a step failure, and not lost. The store closes first."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _CancelsTheStop(ran, "backup"), ran)
    eng._update_check_runner = _Suspends(ran, "update check", swallows=swallows)  # type: ignore[assignment]
    stopping = asyncio.ensure_future(eng.stop())
    try:
        # A swallowed cancel is raised as a bare CancelledError: its message went with it.
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(
                asyncio.CancelledError, match="^$" if swallows else "requested during the stop"
            ),
        ):
            await asyncio.wait_for(stopping, _HANG_SECONDS)
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
        assert not caplog.records, "the cancel was not taken for a failed step"
    finally:
        await _close_if_left_open(eng, closed)


async def test_an_alert_sink_whose_drain_lookup_raises_does_not_skip_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Looking the alert-state drain up runs a sink's own code, so it is a step like the drain."""
    eng, closed = await _engine(tmp_path, monkeypatch)

    class _Sink:
        @property
        def drain_state(self) -> Any:
            raise RuntimeError("synthetic drain lookup fault")

    eng._alert_sink = _Sink()  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError, match="synthetic drain lookup fault"):
            await eng.stop()
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


async def test_a_coordinator_whose_demote_hook_check_raises_does_not_skip_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The isinstance check against the demote-hook Protocol reads the coordinator's own
    attributes, so it is a step like the hook's removal; the coordinator still stops."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    stopped: list[bool] = []

    class _Coordinator:
        @property  # type: ignore[misc]
        def __class__(self) -> type:
            raise RuntimeError("synthetic demote hook check fault")

        async def stop(self) -> None:
            stopped.append(True)

    eng._coordinator = _Coordinator()  # type: ignore[assignment]
    try:
        with pytest.raises(RuntimeError, match="synthetic demote hook check fault"):
            await eng.stop()
        assert stopped == [True]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)
