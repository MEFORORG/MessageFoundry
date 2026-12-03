# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #8190: every Engine.stop step runs under its own guard.

An ordinary error from a step other than the graph stop, or a cancel a step swallows, must not by
itself skip the later steps or the store's close. A failed or cancelled graph stop skips both. With
a graph, a cancel an early step lets out, and a SystemExit or KeyboardInterrupt from an early step,
end the stop where the graph stop would begin, leaving the store open. A CancelledError a step
leaked from a task of its own must not read as a cancel of the stop.
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import engine as engine_module
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner

#: How long a test waits on a stop that must end promptly, so a hang fails the test, not the run.
_PROMPT_SECONDS = 5.0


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
        [logged] = [r for r in caplog.records if "raised in its place" in r.getMessage()]
        assert "first fault" in logged.getMessage()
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
        assert any(
            "held fault" in r.getMessage() and "is dropped" in r.getMessage()
            for r in caplog.records
        )
    finally:
        await _close_if_left_open(eng, closed)


class _Source:
    """An inbound whose stop records that it ran, then returns, or with ``wedged`` never returns
    until it is cancelled."""

    def __init__(self, ran: list[str], *, wedged: bool) -> None:
        self._ran, self._wedged = ran, wedged

    async def stop(self) -> None:
        self._ran.append("inbound stop")
        if self._wedged:
            await asyncio.Event().wait()


def _registry_runner(ran: list[str], *, wedged: bool) -> RegistryRunner:
    """A real registry runner holding one inbound, so its stop is the graph stop main ran."""
    runner = RegistryRunner(Registry(), store=None, egress=EgressSettings(deny_by_default=False))  # type: ignore[arg-type]
    runner._sources["IB_SYNTH"] = _Source(ran, wedged=wedged)  # type: ignore[assignment]
    return runner


async def test_a_cancel_taken_in_an_early_step_does_not_wait_on_a_wedged_graph_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """origin/main left at once on a cancel in an early step. Held, it must not begin the graph
    stop, where a wedged inbound would hold it: the stop raises the cancel there, and the store
    is left open, as main left it."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _Hangs(ran, "backup", entered), ran)
    eng._registry_runner = _registry_runner(ran, wedged=True)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _PROMPT_SECONDS)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        assert ran == ["backup", "update check"], "the graph stop did not begin"
        assert closed == []
        assert not eng._store_close_reached
    finally:
        if not stopping.done():
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)
        await _close_if_left_open(eng, closed)


class _SwallowsTheCancel(_Step):
    """A stop shaped like the engine's runner stops: it awaits its own work and catches the
    CancelledError of that await, so a cancel of the stop delivered there never leaves it."""

    def __init__(self, ran: list[str], name: str, entered: asyncio.Event) -> None:
        super().__init__(ran, name)
        self._entered = entered

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        self._entered.set()
        with contextlib.suppress(asyncio.CancelledError):
            await asyncio.Event().wait()


async def test_a_cancel_an_early_step_swallowed_still_runs_the_graph_stop_and_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The engine's runner stops swallow the cancel of their own await. origin/main then ran the
    graph stop and closed the store, and so must the guard: the cancel, which the count still
    shows, is raised once the close has run. With a wedged inbound the graph stop then waits, as
    on main."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    _wire(eng, _SwallowsTheCancel(ran, "backup", entered), ran)
    eng._registry_runner = _registry_runner(ran, wedged=False)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _PROMPT_SECONDS)
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        assert ran == ["backup", "update check", "inbound stop", "intake monitor"]
        assert closed == [True]
    finally:
        if not stopping.done():
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)
        await _close_if_left_open(eng, closed)


class _RetentionStep(_Step):
    stop_timeout_seconds = 5.0


class _RetentionSwallows(_SwallowsTheCancel):
    stop_timeout_seconds = 5.0


async def test_a_cancel_the_retention_stop_swallowed_still_runs_the_graph_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A cancel the retention stop took, even one it swallowed, lets the graph stop and the close
    run; the early step after it does not read it again as its own."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    eng._retention_runner = _RetentionSwallows(ran, "retention", entered)  # type: ignore[assignment]
    _wire(eng, _Step(ran, "backup"), ran)
    eng._registry_runner = _registry_runner(ran, wedged=False)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _PROMPT_SECONDS)
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        assert ran == ["retention", "backup", "update check", "inbound stop", "intake monitor"]
        assert closed == [True]
    finally:
        if not stopping.done():
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)
        await _close_if_left_open(eng, closed)


async def test_a_cancel_requested_before_the_stop_with_only_a_wedged_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With no step before the graph stop, a cancel requested before stop() would be the graph
    stop's to take: the stop raises it where that stop would begin, without beginning it."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    eng._registry_runner = _registry_runner(ran, wedged=True)

    async def _caller() -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested before the stop")
        await eng.stop()

    caller = asyncio.ensure_future(_caller())
    try:
        with pytest.raises(asyncio.CancelledError, match="requested before the stop"):
            await asyncio.wait_for(caller, _PROMPT_SECONDS)
        assert ran == []
        assert closed == []
    finally:
        if not caller.done():
            caller.cancel()
            await asyncio.gather(caller, return_exceptions=True)
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("first", ["backup", "retention"])
async def test_a_cancel_requested_before_the_stop_with_a_graph(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    """A cancel requested before stop() counts against the first step that runs, where it would
    otherwise have been delivered: before the graph stop it ends the stop there, with the store
    left open, unless that step is the retention stop, whose cancel lets the graph stop and the
    close run."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup"), ran)
    if first == "retention":
        eng._retention_runner = _RetentionStep(ran, "retention")  # type: ignore[assignment]
    eng._registry_runner = _registry_runner(ran, wedged=first == "backup")

    async def _caller() -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested before the stop")
        await eng.stop()

    caller = asyncio.ensure_future(_caller())
    try:
        with pytest.raises(asyncio.CancelledError, match="requested before the stop"):
            await asyncio.wait_for(caller, _PROMPT_SECONDS)
        if first == "backup":
            assert ran == ["backup", "update check"]
            assert closed == []
        else:
            assert ran == ["retention", "backup", "update check", "inbound stop", "intake monitor"]
            assert closed == [True]
    finally:
        if not caller.done():
            caller.cancel()
            await asyncio.gather(caller, return_exceptions=True)
        await _close_if_left_open(eng, closed)


async def test_an_uncancelled_early_failure_still_runs_the_graph_stop_and_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above: an early step's ordinary failure is held, and the graph
    stop and the store's close still run before it is raised."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("synthetic backup stop fault")), ran)
    eng._registry_runner = _registry_runner(ran, wedged=False)
    try:
        with pytest.raises(RuntimeError, match="synthetic backup stop fault"):
            await asyncio.wait_for(eng.stop(), _PROMPT_SECONDS)
        assert ran == ["backup", "update check", "inbound stop", "intake monitor"]
        assert closed == [True]
    finally:
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("first", ["backup", "retention"])
@pytest.mark.parametrize("exit_exc", [SystemExit, KeyboardInterrupt])
async def test_an_exit_from_an_early_step_does_not_wait_on_a_wedged_graph_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, first: str, exit_exc: type[BaseException]
) -> None:
    """origin/main raised a SystemExit or KeyboardInterrupt from an early step at once. Held, it
    must not begin the graph stop, where a wedged inbound would hold the stop without end: the
    stop raises it where that stop would begin, and the store is left open, as main left it."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", exit_exc() if first == "backup" else None), ran)
    if first == "retention":
        eng._retention_runner = _RetentionStep(ran, "retention", exit_exc())  # type: ignore[assignment]
    eng._registry_runner = _registry_runner(ran, wedged=True)
    try:
        with pytest.raises(exit_exc):
            await asyncio.wait_for(eng.stop(), _PROMPT_SECONDS)
        assert "inbound stop" not in ran, "the graph stop did not begin"
        assert ran[-1] == "update check"
        assert closed == []
        assert not eng._store_close_reached
    finally:
        await _close_if_left_open(eng, closed)


class _WaitsForRelease(_Step):
    """A stop that says it began, then waits until the test releases it."""

    def __init__(self, ran: list[str], name: str) -> None:
        super().__init__(ran, name)
        self.entered, self.release = asyncio.Event(), asyncio.Event()

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        self.entered.set()
        await self.release.wait()


async def test_the_first_failed_step_is_logged_when_it_happens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The first failure is raised only once every step has run, so a service killed in a later
    step would lose it unless it is logged when it happens, with its traceback."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _Step(ran, "backup", RuntimeError("first fault")), ran)
    later = _WaitsForRelease(ran, "update check")
    eng._update_check_runner = later  # type: ignore[assignment]
    stopping = asyncio.ensure_future(eng.stop())
    try:
        with caplog.at_level(logging.ERROR, logger=engine_module.__name__):
            await asyncio.wait_for(later.entered.wait(), _PROMPT_SECONDS)
            [logged] = [r for r in caplog.records if "first fault" in r.getMessage()]
            assert "'backup runner'" in logged.getMessage()
            assert logged.exc_info is not None, "logged with its traceback"
            assert isinstance(logged.exc_info[1], RuntimeError)
            later.release.set()
            with pytest.raises(RuntimeError, match="first fault"):
                await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        assert closed == [True]
    finally:
        if not stopping.done():
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)
        await _close_if_left_open(eng, closed)


class _HangingRetention(_Hangs):
    """A retention runner stand-in: its stop waits until the stop is cancelled."""

    stop_timeout_seconds = 5.0


async def test_a_cancel_held_by_the_retention_stop_still_runs_the_graph_stop(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """origin/main held a cancel taken in the retention stop (BACKLOG #6526) and went on to the
    graph stop and the store's close, so that case keeps main's behaviour."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    entered = asyncio.Event()
    eng._retention_runner = _HangingRetention(ran, "retention", entered)  # type: ignore[assignment]
    eng._intake_monitor = _Step(ran, "intake monitor")  # type: ignore[assignment]
    eng._registry_runner = _registry_runner(ran, wedged=False)
    stopping = asyncio.ensure_future(eng.stop())
    try:
        await asyncio.wait_for(entered.wait(), _PROMPT_SECONDS)
        stopping.cancel("the caller's own cancel")
        with pytest.raises(asyncio.CancelledError, match="the caller's own cancel"):
            await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        assert ran == ["retention", "inbound stop", "intake monitor"]
        assert closed == [True]
    finally:
        if not stopping.done():
            stopping.cancel()
            await asyncio.gather(stopping, return_exceptions=True)
        await _close_if_left_open(eng, closed)


class _SuspendsOnce(_Step):
    """A stop that suspends once. A CancelledError delivered there is let out, or with
    ``swallows`` caught and dropped, as a stop that catches it without uncancel() does."""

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


class _RequestsACancelOfTheStop(_Step):
    """A stop that requests a cancel of the stopping task and returns without suspending, so
    the cancel is requested in this step and delivered in a later one."""

    async def stop(self, **_kwargs: Any) -> None:
        self._ran.append(self._name)
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested during the stop")


@pytest.mark.parametrize("swallows", [False, True], ids=["let_out", "swallowed"])
async def test_a_cancel_requested_before_the_stop_is_raised_by_the_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    swallows: bool,
) -> None:
    """A cancel requested before stop() and not yet delivered is a cancel of the stop: not a
    failed step, and not lost to a step that would swallow it. The store still closes first."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _SuspendsOnce(ran, "backup", swallows=swallows), ran)

    async def _caller() -> None:
        task = asyncio.current_task()
        assert task is not None
        task.cancel("requested before the stop")
        await eng.stop()

    caller = asyncio.ensure_future(_caller())
    try:
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(asyncio.CancelledError, match="requested before the stop"),
        ):
            await asyncio.wait_for(caller, _PROMPT_SECONDS)
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
        assert not caplog.records, "the cancel was not taken for a failed step"
    finally:
        await _close_if_left_open(eng, closed)


@pytest.mark.parametrize("swallows", [False, True], ids=["let_out", "swallowed"])
async def test_a_cancel_requested_during_the_stop_is_raised_by_the_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    swallows: bool,
) -> None:
    """A cancel requested in one step and delivered in a later one is still the stop's: not a
    failed step, and not lost to a step that swallows it. The store still closes first."""
    eng, closed = await _engine(tmp_path, monkeypatch)
    ran: list[str] = []
    _wire(eng, _RequestsACancelOfTheStop(ran, "backup"), ran)
    eng._update_check_runner = _SuspendsOnce(ran, "update check", swallows=swallows)  # type: ignore[assignment]
    stopping = asyncio.ensure_future(eng.stop())
    try:
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(asyncio.CancelledError) as raised,
        ):
            await asyncio.wait_for(stopping, _PROMPT_SECONDS)
        if not swallows:
            assert "requested during the stop" in str(raised.value)
        assert ran == ["backup", "update check", "intake monitor"]
        assert closed == [True]
        assert not caplog.records, "the cancel was not taken for a failed step"
    finally:
        await _close_if_left_open(eng, closed)


async def test_an_alert_sink_whose_drain_lookup_raises_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Looking up the sink's drain runs the sink's own code, so it is guarded as a step is."""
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


async def test_a_coordinator_whose_demote_hook_check_raises_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The isinstance check against the demote-hook Protocol reads the coordinator's own class,
    so it is guarded as a step is: the coordinator still stops and the store still closes."""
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
