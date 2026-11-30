# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #3191 item 3: engine.stop() holds the waits it budgets inside the time it is handed.

The managed API lifespan hands engine.stop() the bound its step gets. ``pipeline.engine._StopBudget``
names the waits that bound shortens. With no budget each keeps its fixed bound, as before."""

from __future__ import annotations

import asyncio
import contextlib
import io
import logging
import re
import time
from collections.abc import AsyncIterator
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from messagefoundry.api import app as app_module
from messagefoundry.config.settings import EgressSettings, RetentionSettings
from messagefoundry.pipeline import engine as engine_module
from messagefoundry.pipeline import remote_debug_watch
from messagefoundry.pipeline import retention as retention_module
from messagefoundry.pipeline.crl_reload import CrlReloadRunner
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.retention import RetentionRunner
from messagefoundry.store import row_seal


class _DrainRecorder:
    def __init__(self) -> None:
        self.timeouts: list[float] = []

    async def drain_state(self, timeout: float) -> None:
        self.timeouts.append(timeout)


class _CrlRecorder:
    stop_timeout_seconds = 10.0

    def __init__(self) -> None:
        self.timeouts: list[float | None] = []

    async def stop(self, *, timeout: float | None = None) -> None:
        self.timeouts.append(timeout)


class _WatchRecorder:
    def __init__(self) -> None:
        self.deadlines: list[remote_debug_watch.StopDeadline | None] = []

    async def stop(self, *, deadline: remote_debug_watch.StopDeadline | None = None) -> None:
        self.deadlines.append(deadline)


async def _hangs() -> None:
    await asyncio.Event().wait()


async def _ignores_one_cancel() -> None:
    """A pass whose driver call takes as long to unwind a cancel as it took to hang."""
    with contextlib.suppress(asyncio.CancelledError):
        await asyncio.Event().wait()
    await asyncio.Event().wait()


async def _engine(tmp_path: Path) -> Engine:
    return await Engine.create(
        tmp_path / "stop.db", egress_settings=EgressSettings(deny_by_default=False)
    )


async def _stop(eng: Engine, **kwargs: Any) -> None:
    """engine.stop(), closing the store if the stop raised, so a failing test cannot leave the
    store's non-daemon worker holding the test process open."""
    try:
        await eng.stop(**kwargs)
    except BaseException:
        await eng.store.close()
        raise


def _attach(eng: Engine) -> tuple[_DrainRecorder, _CrlRecorder, _WatchRecorder]:
    drain, crl, watch = _DrainRecorder(), _CrlRecorder(), _WatchRecorder()
    eng._alert_sink = drain  # type: ignore[assignment]
    eng._crl_reload_runner = crl  # type: ignore[assignment]
    eng._remote_debug_watch = watch  # type: ignore[assignment]
    return drain, crl, watch


async def test_a_hung_graph_supervisor_keeps_its_fixed_wait_under_a_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The stop budget does not shorten the supervisor's wait: a hung reconcile gets its fixed
    bound, as on main, however little budget the stop is handed. The bound is lowered here only to
    keep the test short."""
    monkeypatch.setattr(engine_module, "_GRAPH_SUPERVISOR_STOP_SECONDS", 1.0)
    eng = await _engine(tmp_path)
    await eng.drain_config_writes(0.0)
    supervisor = asyncio.ensure_future(_hangs())
    eng._graph_supervisor = supervisor
    began = time.monotonic()
    await _stop(eng, budget_seconds=0.1)
    took = time.monotonic() - began
    assert supervisor.cancelled()
    assert took >= 0.95, took


def test_the_supervisor_wait_is_mains_fixed_ten_seconds() -> None:
    assert engine_module._GRAPH_SUPERVISOR_STOP_SECONDS == 10.0


async def test_under_a_budget_the_budgeted_waits_are_shortened_to_fit(tmp_path: Path) -> None:
    eng = await _engine(tmp_path)
    drain, crl, watch = _attach(eng)
    loop = asyncio.get_running_loop()
    began = loop.time()
    await _stop(eng, budget_seconds=2.0)
    [crl_wait] = crl.timeouts
    [watch_deadline] = watch.deadlines
    [drain_wait] = drain.timeouts
    assert crl_wait is not None and watch_deadline is not None
    close = engine_module._STOP_CLOSE_ALLOWANCE_SECONDS
    floor = engine_module._STOP_WAIT_FLOOR_SECONDS
    share = engine_module._STOP_WAIT_SHARE_SECONDS
    # The gate is open, so the full config-write drain is kept back for.
    watch_kept = close + share + engine_module._CONFIG_WRITE_DRAIN_SECONDS
    # Past what is kept, the CRL wait is at its floor: the budget is all spoken for.
    assert crl_wait == pytest.approx(floor)
    assert watch_deadline.loop_time == pytest.approx(began + 2.0 - watch_kept, abs=0.05)
    # The stand-ins return at once, so the drain sees nearly the whole budget left.
    assert 2.0 - close - 0.5 <= drain_wait <= 2.0 - close


async def test_a_closed_idle_config_gate_keeps_nothing_back_for_its_drain(tmp_path: Path) -> None:
    """The managed lifespan closes the gate before engine.stop(); with no write running, the late
    drain returns at once, so the waits before it get that time."""
    eng = await _engine(tmp_path)
    _drain, crl, _watch = _attach(eng)
    await eng.drain_config_writes(0.0)
    await _stop(eng, budget_seconds=2.0)
    [crl_wait] = crl.timeouts
    kept = (
        engine_module._STOP_CLOSE_ALLOWANCE_SECONDS
        + 2 * engine_module._STOP_WAIT_SHARE_SECONDS
        + remote_debug_watch.STOP_FLOOR_SECONDS
    )
    assert crl_wait is not None
    assert 2.0 - kept - 0.5 <= crl_wait <= 2.0 - kept


async def test_a_budget_with_room_leaves_every_fixed_bound_as_it_was(tmp_path: Path) -> None:
    eng = await _engine(tmp_path)
    drain, crl, watch = _attach(eng)
    await _stop(eng, budget_seconds=60.0)
    assert crl.timeouts == [crl.stop_timeout_seconds]
    assert drain.timeouts == [engine_module._ALERT_STATE_DRAIN_SECONDS]
    [deadline] = watch.deadlines
    assert deadline is not None


async def test_with_no_budget_every_wait_keeps_its_fixed_bound(tmp_path: Path) -> None:
    eng = await _engine(tmp_path)
    drain, crl, watch = _attach(eng)
    await _stop(eng)
    assert crl.timeouts == [crl.stop_timeout_seconds]
    assert watch.deadlines == [None]
    assert drain.timeouts == [engine_module._ALERT_STATE_DRAIN_SECONDS]


def test_the_budget_never_lengthens_a_wait_past_its_fixed_bound() -> None:
    async def _check() -> None:
        budget = engine_module._StopBudget(0.0)
        assert budget.wait(0.05, kept=1.0) == 0.05
        assert budget.wait(5.0, kept=1.0) == engine_module._STOP_WAIT_FLOOR_SECONDS

    asyncio.run(_check())


def test_the_time_kept_after_the_crl_wait_fits_the_engine_reserve() -> None:
    """The CRL runner's wait comes second, after the retention runner's (see the retention test
    below), so it keeps back the most of the waits after it. With the managed lifespan's closed gate
    and a write still running, the late drain's fixed bound is kept; the CRL wait must still get
    more than its floor inside the reserve."""
    kept = (
        engine_module._STOP_CLOSE_ALLOWANCE_SECONDS
        + engine_module._CONFIG_WRITE_LATE_DRAIN_SECONDS
        + 2 * engine_module._STOP_WAIT_SHARE_SECONDS
        + remote_debug_watch.STOP_FLOOR_SECONDS
    )
    assert kept + engine_module._STOP_WAIT_FLOOR_SECONDS < app_module._ENGINE_STOP_RESERVE_SECONDS


class _RetentionRecorder:
    stop_timeout_seconds = 5.0

    def __init__(self) -> None:
        self.timeouts: list[float | None] = []

    async def stop(self, *, timeout: float | None = None) -> None:
        self.timeouts.append(timeout)


async def test_the_retention_stop_is_held_inside_the_budget(tmp_path: Path) -> None:
    """BACKLOG #6526: the retention runner's stop is the first budgeted wait, so it keeps back
    the CRL wait's share and everything that wait keeps."""
    eng = await _engine(tmp_path)
    _attach(eng)
    retention = _RetentionRecorder()
    eng._retention_runner = retention  # type: ignore[assignment]
    await eng.drain_config_writes(0.0)
    await _stop(eng, budget_seconds=3.0)
    [wait] = retention.timeouts
    kept = (
        engine_module._STOP_CLOSE_ALLOWANCE_SECONDS
        + 3 * engine_module._STOP_WAIT_SHARE_SECONDS
        + remote_debug_watch.STOP_FLOOR_SECONDS
    )
    assert wait is not None
    # 3 s, so the lower bound is above zero and the assertion can fail on a wait cut to the floor.
    assert 0.0 < 3.0 - kept - 0.5 <= wait <= 3.0 - kept


async def test_with_no_budget_the_retention_stop_keeps_its_fixed_bound(tmp_path: Path) -> None:
    eng = await _engine(tmp_path)
    _attach(eng)
    retention = _RetentionRecorder()
    eng._retention_runner = retention  # type: ignore[assignment]
    await _stop(eng)
    assert retention.timeouts == [retention.stop_timeout_seconds]


async def test_a_cancel_during_the_retention_wait_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #6526: the retention stop passes a cancel of its caller on once its bounded wait
    ends. engine.stop() must still reach the store's close, and raise the cancel after it."""
    monkeypatch.setattr(retention_module, "_STOP_WAIT_SECONDS", 0.3)
    eng = await _engine(tmp_path)
    runner = RetentionRunner(eng.store, RetentionSettings(messages_days=1))
    entered = asyncio.Event()

    async def pass_hangs(now: float | None = None) -> None:
        entered.set()
        await _ignores_one_cancel()

    monkeypatch.setattr(runner, "run_once", pass_hangs)
    eng._retention_runner = runner
    runner.start()
    loop_task = runner._task
    assert loop_task is not None
    closed: list[bool] = []
    real_close = eng.store.close

    async def _close() -> None:
        closed.append(True)
        await real_close()

    monkeypatch.setattr(eng.store, "close", _close)
    try:
        await asyncio.wait_for(entered.wait(), 10)
        stopping = asyncio.ensure_future(eng.stop())
        await asyncio.sleep(0.1)
        assert not stopping.done()
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stopping
        assert closed == [True]
    finally:
        loop_task.cancel()
        await asyncio.gather(loop_task, return_exceptions=True)
        if not closed:
            await real_close()


def test_the_time_kept_after_the_retention_wait_fits_the_engine_reserve() -> None:
    """The retention wait now comes first, so it keeps back the most: the CRL wait's share on
    top of what the CRL wait keeps. It must still get more than its floor inside the reserve."""
    kept = (
        engine_module._STOP_CLOSE_ALLOWANCE_SECONDS
        + engine_module._CONFIG_WRITE_LATE_DRAIN_SECONDS
        + 3 * engine_module._STOP_WAIT_SHARE_SECONDS
        + remote_debug_watch.STOP_FLOOR_SECONDS
    )
    assert kept + engine_module._STOP_WAIT_FLOOR_SECONDS < app_module._ENGINE_STOP_RESERVE_SECONDS


async def test_the_managed_lifespan_hands_engine_stop_its_bound() -> None:
    """Before BACKLOG #3191 the step called engine.stop() with nothing, so no wait inside it
    knew the window."""
    seen: list[float | None] = []

    async def _fake_stop(*, budget_seconds: float | None = None) -> None:
        seen.append(budget_seconds)

    state = SimpleNamespace(
        outliving_operations=object(),
        upload_store=object(),
        approval_gate=object(),
        connscale_executor=None,
    )
    part: Any = object()
    steps = app_module._managed_teardown_steps(
        SimpleNamespace(state=state),  # type: ignore[arg-type]
        SimpleNamespace(stop=_fake_stop),  # type: ignore[arg-type]
        part,
        part,
        background=[],
        upload_retention_runner=part,
        security_notifier=part,
        remove_security_signals=lambda: None,
        notifier=part,
    )
    [step] = [s for s in steps if s.label == "engine.stop()"]
    await step.run(3.25)
    assert seen == [3.25]


async def test_the_remote_debug_watch_ends_both_waits_by_its_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A last pass that hangs, and then hangs again unwinding its cancel, is let go by the deadline,
    not after twice the module's fixed bound."""
    monkeypatch.setattr(remote_debug_watch, "_STOP_SECONDS", 30.0)
    store: Any = object()
    watch = remote_debug_watch.RemoteDebugRefusalWatch(store, read=lambda: 0)
    task = asyncio.ensure_future(_ignores_one_cancel())
    watch._task = task
    loop = asyncio.get_running_loop()
    began = loop.time()
    try:
        await watch.stop(deadline=remote_debug_watch.StopDeadline(began + 0.4))
        assert loop.time() - began < 2.0
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_the_crl_runner_abandons_a_hung_pass_at_the_timeout_it_is_handed() -> None:
    runner = CrlReloadRunner(stop_timeout_seconds=30.0)
    runner._task = asyncio.ensure_future(_hangs())
    began = time.monotonic()
    await runner.stop(timeout=0.2)
    assert time.monotonic() - began < 2.0


async def _unwinds_slowly(release: asyncio.Event) -> None:
    """A pass whose cancel lands only once ``release`` is set."""
    try:
        await asyncio.Event().wait()
    except asyncio.CancelledError:
        await release.wait()
        raise


async def test_a_cancel_during_the_crl_runner_first_wait_propagates_as_on_main(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The budget changes only the CRL runner's timeout, not its cancel handling, which stays
    main's: a cancel of the caller during the wait for the pass cancels the pass and is raised,
    and the stop-time resolve does not run (measured on main 72ac872c9cd)."""
    runner = CrlReloadRunner(stop_timeout_seconds=30.0)
    resolved: list[bool] = []
    monkeypatch.setattr(runner, "_resolve", lambda _keys, _why: resolved.append(True))
    pass_task = asyncio.ensure_future(_hangs())
    runner._task = pass_task
    stopping = asyncio.ensure_future(runner.stop(timeout=30.0))
    try:
        await asyncio.sleep(0.1)
        assert not stopping.done()
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stopping
        await asyncio.sleep(0)
        assert pass_task.cancelled()
        assert resolved == []
    finally:
        pass_task.cancel()
        await asyncio.gather(pass_task, return_exceptions=True)


async def test_a_cancel_of_engine_stop_during_the_crl_first_wait_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #8190 items 32 and 68: the CRL stop is a held step now, so a cancel during it is
    held, the store still closes, and the cancel is raised after it. Before, the CRL stop
    came ahead of the guarded teardown, and a cancel there left the store open."""
    eng = await _engine(tmp_path)
    runner = CrlReloadRunner(stop_timeout_seconds=30.0)
    pass_task = asyncio.ensure_future(_hangs())
    runner._task = pass_task
    eng._crl_reload_runner = runner
    closed: list[bool] = []
    real_close = eng.store.close

    async def _close() -> None:
        closed.append(True)
        await real_close()

    monkeypatch.setattr(eng.store, "close", _close)
    stopping = asyncio.ensure_future(eng.stop(budget_seconds=60.0))
    try:
        await asyncio.sleep(0.1)
        assert not stopping.done()
        stopping.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stopping
        await asyncio.sleep(0)
        assert pass_task.cancelled()
        assert closed == [True]
    finally:
        pass_task.cancel()
        await asyncio.gather(pass_task, return_exceptions=True)
        if not closed:
            await real_close()


async def test_the_crl_runner_stop_does_not_raise_its_own_cancel_of_the_pass() -> None:
    """The control: the stop's own cancel of a pass that outran the timeout is not raised, however
    long the cancel takes to land."""
    release = asyncio.Event()
    asyncio.get_running_loop().call_later(0.2, release.set)
    runner = CrlReloadRunner(stop_timeout_seconds=30.0)
    pass_task = asyncio.ensure_future(_unwinds_slowly(release))
    runner._task = pass_task
    await asyncio.wait_for(runner.stop(timeout=0.05), 5.0)
    assert pass_task.cancelled()


async def test_the_watch_warning_says_a_pass_that_outlived_its_cancel_may_still_run(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A pass still running after the cancel's wait can outlive the store's close, so the
    WARNING must not say it was cancelled."""
    store: Any = object()
    watch = remote_debug_watch.RemoteDebugRefusalWatch(store, read=lambda: 0)
    task = asyncio.ensure_future(_ignores_one_cancel())
    watch._task = task
    deadline = remote_debug_watch.StopDeadline(asyncio.get_running_loop().time() + 0.3)
    try:
        with caplog.at_level(logging.WARNING, logger=remote_debug_watch.__name__):
            await watch.stop(deadline=deadline)
        assert not task.done()
        [record] = [r for r in caplog.records if "remote-debug refusal watch" in r.getMessage()]
        message = record.getMessage()
        assert "may still be running when the store closes" in message
        assert "was cancelled" not in message
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


async def test_the_watch_warning_says_a_pass_whose_cancel_landed_was_cancelled(
    caplog: pytest.LogCaptureFixture,
) -> None:
    store: Any = object()
    watch = remote_debug_watch.RemoteDebugRefusalWatch(store, read=lambda: 0)
    task = asyncio.ensure_future(_hangs())
    watch._task = task
    deadline = remote_debug_watch.StopDeadline(asyncio.get_running_loop().time() + 0.3)
    try:
        with caplog.at_level(logging.WARNING, logger=remote_debug_watch.__name__):
            await watch.stop(deadline=deadline)
        assert task.cancelled()
        [record] = [r for r in caplog.records if "remote-debug refusal watch" in r.getMessage()]
        assert "was cancelled" in record.getMessage()
        assert "may still be running" not in record.getMessage()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)


def test_the_watch_deadline_and_the_crl_timeout_are_typed_apart() -> None:
    """The watch takes an event-loop time and the CRL runner a relative timeout. A relative timeout
    passed as the deadline would silently give each wait the floor, so the deadline is its own
    type. The tests' mypy leg runs with warn_unused_ignores, so each ignore below fails that leg if
    the swapped call it sits on ever type-checks."""

    async def _swapped(
        watch: remote_debug_watch.RemoteDebugRefusalWatch, runner: CrlReloadRunner
    ) -> None:
        await watch.stop(deadline=1.5)  # type: ignore[arg-type]
        await runner.stop(timeout=remote_debug_watch.StopDeadline(1.5))  # type: ignore[arg-type]

    assert not isinstance(remote_debug_watch.StopDeadline(1.5), float)
    assert callable(_swapped)


class _Raises:
    """A stop step that raises ``exc``, and records that it ran."""

    def __init__(self, exc: BaseException, ran: list[str], name: str) -> None:
        self._exc, self._ran, self._name = exc, ran, name

    async def stop(self) -> None:
        self._ran.append(self._name)
        raise self._exc


class _Records:
    def __init__(self, ran: list[str], name: str) -> None:
        self._ran, self._name = ran, name

    async def stop(self) -> None:
        self._ran.append(self._name)


@contextlib.asynccontextmanager
async def _recording_close(
    eng: Engine, monkeypatch: pytest.MonkeyPatch, ran: list[str]
) -> AsyncIterator[None]:
    """Record the store's close in ``ran``; close it unrecorded on the way out if the stop did
    not, so a stop that skips the close cannot leave the store's worker holding the process."""
    real_close = eng.store.close

    async def _close() -> None:
        ran.append("store close")
        await real_close()

    monkeypatch.setattr(eng.store, "close", _close)
    try:
        yield
    finally:
        if "store close" not in ran:
            await real_close()


def _engine_errors(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if r.name == engine_module.__name__]


def _held_then_noted(caplog: pytest.LogCaptureFixture, step: str, by: str) -> None:
    """The engine logged ``step``'s RuntimeError, with its traceback, when it was held, then
    noted that ``by`` is raised in its place, and logged nothing else."""
    held, note = _engine_errors(caplog)
    assert f"step {step!r} failed; it is held and raised at the end" in held.getMessage()
    assert held.exc_info is not None and isinstance(held.exc_info[1], RuntimeError)
    assert f"{step!r} failed, as logged when it was held, and {by} is raised" in note.getMessage()
    assert note.exc_info is None, "the replaced error's traceback was logged twice"


async def test_an_early_stop_step_that_raises_skips_no_later_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """BACKLOG #8190 items 32 and 68: a runner stop ahead of the intake monitor that raised
    skipped the monitor's stop, the drains and the store's close. Every step runs now, and the
    error is raised once the store has closed. It is also logged, once, with its step's name and
    traceback, when it is held, so a process killed before the end does not lose it (the Lander's
    hold H1)."""
    eng = await _engine(tmp_path)
    drain, _crl, _watch = _attach(eng)
    ran: list[str] = []
    eng._backup_runner = _Raises(RuntimeError("synthetic backup stop"), ran, "backup")  # type: ignore[assignment]
    eng._update_check_runner = _Records(ran, "update check")  # type: ignore[assignment]
    eng._intake_monitor = _Records(ran, "intake monitor")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(RuntimeError, match="synthetic backup stop"),
        ):
            await eng.stop()
    assert ran == ["backup", "update check", "intake monitor", "store close"]
    assert len(drain.timeouts) == 1, "the alert-state drain was skipped"
    [record] = _engine_errors(caplog)
    assert "engine stop step 'backup runner' failed; it is held and raised at the end" in (
        record.getMessage()
    )
    assert record.exc_info is not None and isinstance(record.exc_info[1], RuntimeError)


async def test_an_intake_monitor_stop_that_raises_an_error_still_closes_the_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """BACKLOG #8190 item 7: the monitor's stop was guarded against a cancel only, so any other
    error from it skipped the drains and the store's close."""
    eng = await _engine(tmp_path)
    drain, _crl, _watch = _attach(eng)
    ran: list[str] = []
    monitor = _Raises(RuntimeError("synthetic monitor stop"), ran, "intake monitor")
    eng._intake_monitor = monitor  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with pytest.raises(RuntimeError, match="synthetic monitor stop"):
            await eng.stop()
    assert ran == ["intake monitor", "store close"]
    assert len(drain.timeouts) == 1
    assert eng._intake_monitor is None


async def test_a_second_stop_step_failure_is_logged_and_the_first_is_raised(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Only one error can be raised. Each is logged when it is held, naming its step, the first
    as well as the later ones, rather than lost."""
    eng = await _engine(tmp_path)
    ran: list[str] = []
    eng._backup_runner = _Raises(RuntimeError("first"), ran, "backup")  # type: ignore[assignment]
    eng._update_check_runner = _Raises(ValueError("second"), ran, "update check")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(RuntimeError, match="first"),
        ):
            await eng.stop()
    assert ran == ["backup", "update check", "store close"]
    first, second = _engine_errors(caplog)
    assert "step 'backup runner' failed; it is held and raised at the end" in first.getMessage()
    assert first.exc_info is not None and isinstance(first.exc_info[1], RuntimeError)
    assert "'update check runner' failed after the 'backup runner' step" in second.getMessage()
    assert second.exc_info is not None and isinstance(second.exc_info[1], ValueError)


async def test_a_cancel_in_an_early_step_is_raised_and_its_held_error_logged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cancel is raised in place of an error a step raised. That error was logged when it was
    held, and the replacement is noted."""
    eng = await _engine(tmp_path)
    ran: list[str] = []
    eng._backup_runner = _Raises(RuntimeError("held"), ran, "backup")  # type: ignore[assignment]
    eng._cert_expiry_runner = _Raises(asyncio.CancelledError(), ran, "cert")  # type: ignore[assignment]
    eng._update_check_runner = _Records(ran, "update check")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(asyncio.CancelledError),
        ):
            await eng.stop()
    assert ran == ["backup", "cert", "update check", "store close"]
    _held_then_noted(caplog, "backup runner", "a cancel")


@pytest.mark.parametrize(
    "graph_stop",
    [RuntimeError("graph stop"), asyncio.CancelledError(), SystemExit(3)],
    ids=["error", "cancel", "system-exit"],
)
async def test_a_graph_stop_that_fails_ends_the_stop_with_the_store_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    graph_stop: BaseException,
) -> None:
    """The graph's stop is the one step not held: a graph whose stop failed may still be
    serving, so nothing that needs it stopped runs, the store stays open and the Transit lease is
    kept. An earlier held error was logged when it was held, and this one is raised in its
    place."""
    monkeypatch.setattr(row_seal, "_leases", 0)
    eng = await _engine(tmp_path)
    drain, _crl, _watch = _attach(eng)
    ran: list[str] = []
    eng._backup_runner = _Raises(RuntimeError("held"), ran, "backup")  # type: ignore[assignment]
    eng._registry_runner = _Raises(graph_stop, ran, "registry")  # type: ignore[assignment]
    eng._intake_monitor = _Records(ran, "intake monitor")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(type(graph_stop)),
        ):
            await eng.stop()
    assert ran == ["backup", "registry"]
    assert drain.timeouts == []
    assert not eng._store_close_reached
    assert row_seal._leases == 1, "the lease was released under a graph that may be serving"
    await eng.release_transit_pools(0.0)
    _held_then_noted(caplog, "backup runner", type(graph_stop).__name__)


async def test_a_held_cancel_outranks_a_graph_stop_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """A cancel held from a step ahead of the graph is raised in place of the graph's error,
    which is logged, rather than lost."""
    monkeypatch.setattr(row_seal, "_leases", 0)
    eng = await _engine(tmp_path)
    ran: list[str] = []
    eng._backup_runner = _Raises(asyncio.CancelledError(), ran, "backup")  # type: ignore[assignment]
    eng._registry_runner = _Raises(RuntimeError("graph stop"), ran, "registry")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(asyncio.CancelledError),
        ):
            await eng.stop()
    assert ran == ["backup", "registry"]
    assert row_seal._leases == 1
    await eng.release_transit_pools(0.0)
    [record] = _engine_errors(caplog)
    assert "the graph's stop failed, and a cancel is raised in its place" in record.getMessage()
    assert record.exc_info is not None and isinstance(record.exc_info[1], RuntimeError)


async def test_a_system_exit_ahead_of_the_graph_ends_the_stop_with_the_store_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A SystemExit is not held as an error is. Ahead of the graph's stop it ends the stop there,
    so the store is not closed under a graph that was never stopped."""
    monkeypatch.setattr(row_seal, "_leases", 0)
    eng = await _engine(tmp_path)
    ran: list[str] = []
    eng._cert_expiry_runner = _Raises(SystemExit(3), ran, "cert")  # type: ignore[assignment]
    eng._update_check_runner = _Records(ran, "update check")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with pytest.raises(SystemExit):
            await eng.stop()
    assert ran == ["cert"]
    assert row_seal._leases == 1
    await eng.release_transit_pools(0.0)


async def test_a_system_exit_after_the_graph_skips_the_rest_but_not_the_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """After the graph's stop, a SystemExit skips the steps left, the store still closes, and it
    is raised in place of an earlier error, which was logged when it was held."""
    eng = await _engine(tmp_path)
    drain, _crl, _watch = _attach(eng)
    ran: list[str] = []
    eng._backup_runner = _Raises(RuntimeError("held"), ran, "backup")  # type: ignore[assignment]
    eng._intake_monitor = _Raises(SystemExit(3), ran, "intake monitor")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with (
            caplog.at_level(logging.ERROR, logger=engine_module.__name__),
            pytest.raises(SystemExit),
        ):
            await eng.stop()
    assert ran == ["backup", "intake monitor", "store close"]
    assert drain.timeouts == [], "a step after the SystemExit ran"
    _held_then_noted(caplog, "backup runner", "SystemExit")


class _GraphHeld:
    """A graph whose stop waits until the test lets it go, so the log can be read while it runs.
    A slow graph stop can outlast a supervisor's kill window (docs/SERVICE.md)."""

    def __init__(self, ran: list[str], name: str = "registry") -> None:
        self._ran, self._name = ran, name
        self.entered = asyncio.Event()
        self.release = asyncio.Event()

    async def stop(self) -> None:
        self._ran.append(self._name)
        self.entered.set()
        await self.release.wait()


async def _settle(observer: asyncio.Future[None]) -> None:
    """End an observer the stop never reached: a stop that raised early must report its own
    failure, not wait out the observer's timeout and hide it behind a TimeoutError. The
    assertion on what the observer saw then fails instead."""
    if not observer.done():
        observer.cancel()
    await asyncio.gather(observer, return_exceptions=True)


def _logged_with_traceback(caplog: pytest.LogCaptureFixture) -> list[str]:
    """The steps whose held error the engine has logged so far, with a traceback, in order."""
    named = []
    for record in _engine_errors(caplog):
        found = re.search(r"engine stop step '([^']+)' failed", record.getMessage())
        if found and record.exc_info is not None and record.exc_info[2] is not None:
            named.append(found.group(1))
    return named


@pytest.mark.parametrize(
    ("steps", "logged", "raised"),
    [
        ({"backup": RuntimeError("one")}, ["backup runner"], RuntimeError),
        (
            {"backup": RuntimeError("first"), "update": ValueError("second")},
            ["backup runner", "update check runner"],
            RuntimeError,
        ),
        (
            {"backup": RuntimeError("held"), "cert": asyncio.CancelledError()},
            ["backup runner"],
            asyncio.CancelledError,
        ),
        (
            {"backup": asyncio.CancelledError(), "update": RuntimeError("after the cancel")},
            ["update check runner"],
            asyncio.CancelledError,
        ),
        (
            {"backup": RuntimeError("held"), "monitor": SystemExit(4)},
            ["backup runner"],
            SystemExit,
        ),
    ],
    ids=["one-error", "two-errors", "error-then-cancel", "cancel-then-error", "error-system-exit"],
)
async def test_a_held_error_is_logged_before_the_graph_stop_ends(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    steps: dict[str, BaseException],
    logged: list[str],
    raised: type[BaseException],
) -> None:
    """The Lander's hold H1 on BACKLOG #8190: a held error was logged only once the whole stop
    ended, so a process killed while the graph's stop still ran lost it. Each is logged, with its
    step's name and traceback, before the next step starts; what runs, in what order, and what
    is raised at the end are unchanged."""
    eng = await _engine(tmp_path)
    ran: list[str] = []
    graph = _GraphHeld(ran)
    eng._registry_runner = graph  # type: ignore[assignment]
    slots = {
        "backup": "_backup_runner",
        "cert": "_cert_expiry_runner",
        "update": "_update_check_runner",
        "monitor": "_intake_monitor",
    }
    for key, exc in steps.items():
        setattr(eng, slots[key], _Raises(exc, ran, key))
    seen: list[list[str]] = []

    async def observe() -> None:
        # Its own task, so the stop runs in the test's: a SystemExit leaves a task's step and
        # the loop with it, rather than being held in the task.
        try:
            await asyncio.wait_for(graph.entered.wait(), 10.0)
            seen.append(_logged_with_traceback(caplog))
        finally:
            graph.release.set()

    async with _recording_close(eng, monkeypatch, ran):
        with caplog.at_level(logging.ERROR, logger=engine_module.__name__):
            observer = asyncio.ensure_future(observe())
            try:
                with pytest.raises(raised):
                    await eng.stop()
            finally:
                graph.release.set()
                await _settle(observer)
    assert seen == [logged], "not logged while the graph's stop ran"
    before = [key for key in ("backup", "cert", "update") if key in steps]
    assert ran[: len(before) + 1] == [*before, "registry"]
    assert _logged_with_traceback(caplog) == logged, "a held error was logged twice"


class _CrlHeld(_GraphHeld):
    """A CRL reload stop, between the early runners and the graph, that waits until let go."""

    stop_timeout_seconds = 10.0

    async def stop(self, *, timeout: float | None = None) -> None:
        await super().stop()


async def test_a_held_error_is_logged_before_the_next_slow_step_ends(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """H1 says before the next step starts, not only before the graph's stop: a process killed
    during the budgeted CRL wait, ahead of the graph, has the earlier error logged already."""
    eng = await _engine(tmp_path)
    ran: list[str] = []
    crl = _CrlHeld(ran, "crl")
    eng._crl_reload_runner = crl  # type: ignore[assignment]
    eng._backup_runner = _Raises(RuntimeError("before the CRL"), ran, "backup")  # type: ignore[assignment]
    seen: list[list[str]] = []

    async def observe() -> None:
        try:
            await asyncio.wait_for(crl.entered.wait(), 10.0)
            seen.append(_logged_with_traceback(caplog))
        finally:
            crl.release.set()

    async with _recording_close(eng, monkeypatch, ran):
        with caplog.at_level(logging.ERROR, logger=engine_module.__name__):
            observer = asyncio.ensure_future(observe())
            try:
                with pytest.raises(RuntimeError, match="before the CRL"):
                    await eng.stop()
            finally:
                crl.release.set()
                await _settle(observer)
    assert seen == [["backup runner"]], "not logged while the CRL stop ran"
    assert ran == ["backup", "crl", "store close"]


async def test_a_held_error_survives_the_stop_coroutine_being_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """H1: a stop coroutine closed while the graph's stop ran took a held error with it, and
    nothing logged it. It is logged when it is held, so the close loses nothing."""
    eng = await _engine(tmp_path)
    ran: list[str] = []
    graph = _GraphHeld(ran)
    eng._registry_runner = graph  # type: ignore[assignment]
    eng._backup_runner = _Raises(RuntimeError("held at close"), ran, "backup")  # type: ignore[assignment]
    async with _recording_close(eng, monkeypatch, ran):
        with caplog.at_level(logging.ERROR, logger=engine_module.__name__):
            stopping = eng.stop()
            stopping.send(None)  # runs to the graph's stop, which waits
            assert graph.entered.is_set()
            stopping.close()
        await eng.release_transit_pools(0.0)
    assert ran == ["backup", "registry"]
    assert _logged_with_traceback(caplog) == ["backup runner"]


async def test_a_held_error_is_logged_redacted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """H1: a patient name planted in a PID-shaped segment of the held error is redacted in the
    filtered log, while the graph's stop still runs. The unfiltered control shows the name, so the
    check can see it. This does not show that a name anywhere else is redacted."""
    from tests._phi_log_capture import filtered_sink

    planted = "ZZPLANTEDSURNAME"
    error = RuntimeError(f"bad row PID|1||SYN90001^^^SYN^MR||{planted}^QQGIVEN||19700101|F")
    eng = await _engine(tmp_path)
    ran: list[str] = []
    graph = _GraphHeld(ran)
    eng._registry_runner = graph  # type: ignore[assignment]
    eng._backup_runner = _Raises(error, ran, "backup")  # type: ignore[assignment]
    control_out = io.StringIO()
    control = logging.StreamHandler(control_out)
    engine_log = logging.getLogger(engine_module.__name__)
    # The control first: the filters rewrite the one record every later handler sees.
    engine_log.addHandler(control)
    try:
        async with _recording_close(eng, monkeypatch, ran):
            with filtered_sink(engine_module.__name__) as sink:
                stopping = asyncio.ensure_future(eng.stop())
                try:
                    await asyncio.wait_for(graph.entered.wait(), 10.0)
                    seen_control, seen_filtered = control_out.getvalue(), sink.text
                finally:
                    graph.release.set()
                    with pytest.raises(RuntimeError):
                        await stopping
    finally:
        engine_log.removeHandler(control)
    assert planted in seen_control, "the control did not log the planted name"
    assert "'backup runner' failed" in seen_filtered
    assert "Traceback" in seen_filtered
    assert planted not in seen_filtered
