# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Supervisor shutdown races: a cancel during a spawn, and a second cancel during the drain.

Most tests here drive a cancellation of :meth:`Supervisor.run` at an awkward moment, as the
signal handlers did before; the last ones send real signals, which now only call
:meth:`Supervisor.stop` (BACKLOG #5894). The tests inject a fake spawn and a
fake process, so no real subprocess is launched."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal
import sys
from collections.abc import Awaitable, Callable

import pytest

from messagefoundry.pipeline.supervisor import (
    ShardDrainError,
    ShardSpec,
    Supervisor,
    _ctrl_c_cancelled_this_loop,
    _restore_signal,
    _run_supervisor,
    _ShutdownRoute,
    _stop_crl_reload,
)
from tests.test_supervisor import _spec


class _Proc:
    """A stand-in for asyncio's Process. ``terminate()`` is only recorded, so the child keeps
    running until ``kill()``; that makes the drain wait out its grace and then force it."""

    pid = 4242

    def __init__(
        self,
        *,
        exit_on_terminate: bool = False,
        exit_on_kill: bool = True,
        terminate_error: BaseException | None = None,
        kill_error: BaseException | None = None,
    ) -> None:
        self.returncode: int | None = None
        self._exited = asyncio.Event()
        self._exit_on_terminate = exit_on_terminate
        self._exit_on_kill = exit_on_kill
        self._terminate_error = terminate_error
        self._kill_error = kill_error
        self.terminated = asyncio.Event()
        self.waiting = asyncio.Event()
        self.killed = False

    def _finish(self, rc: int) -> None:
        if self.returncode is None:
            self.returncode = rc
            self._exited.set()

    async def wait(self) -> int:
        self.waiting.set()
        await self._exited.wait()
        assert self.returncode is not None
        return self.returncode

    def terminate(self) -> None:
        self.terminated.set()
        if self._terminate_error is not None:
            raise self._terminate_error
        if self._exit_on_terminate:
            self._finish(-15)

    def kill(self) -> None:
        self.killed = True
        if self._kill_error is not None:
            raise self._kill_error
        if self._exit_on_kill:
            self._finish(-9)


def _spawner(
    fn: Callable[[ShardSpec], Awaitable[_Proc]],
) -> Callable[[ShardSpec], Awaitable[asyncio.subprocess.Process]]:
    """As tests/test_supervisor.py's, for this file's fake, which answers every call Supervisor
    makes on a process."""
    return fn  # type: ignore[return-value]


@pytest.mark.asyncio
async def test_cancel_while_a_child_is_being_spawned_still_drains_that_child() -> None:
    # The process exists before the spawn's await returns, as with a real launch whose fork has
    # happened. A cancel landing in that window must not lose the child.
    proc = _Proc(exit_on_terminate=True)
    entered = asyncio.Event()
    release = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        entered.set()
        await release.wait()
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=5.0)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(entered.wait(), 5)
    runner.cancel()
    await asyncio.sleep(0)
    release.set()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(runner, 5)
    assert proc.terminated.is_set()
    assert proc.returncode is not None


@pytest.mark.asyncio
async def test_second_cancel_during_the_drain_does_not_strand_the_child() -> None:
    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.2)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    runner.cancel()  # first signal
    await asyncio.wait_for(proc.terminated.wait(), 5)
    runner.cancel()  # second signal, while the drain waits out the grace
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(runner, 5)
    assert proc.killed
    assert proc.returncode == -9


@pytest.mark.asyncio
async def test_cancel_during_a_stop_drain_still_forces_the_child_then_raises() -> None:
    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.2)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    await asyncio.wait_for(proc.terminated.wait(), 5)
    runner.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(runner, 5)
    assert proc.killed


@pytest.mark.asyncio
async def test_a_failed_drain_is_raised_and_still_stops_the_siblings() -> None:
    # Engine shard "a" refuses both the stop request and the kill (Windows can refuse either). That
    # must reach the caller, not end as a clean shutdown, and must not stop "b" being drained.
    a = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))
    b = _Proc(exit_on_terminate=True)

    async def spawn(spec: ShardSpec) -> _Proc:
        return a if spec.shard == "a" else b

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=0.2)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(a.waiting.wait(), 5)
    await asyncio.wait_for(b.waiting.wait(), 5)
    sup.stop()
    with pytest.raises(ShardDrainError) as caught:
        await asyncio.wait_for(runner, 5)
    assert isinstance(caught.value.__cause__, PermissionError)
    assert b.terminated.is_set()
    assert b.returncode == -15


@pytest.mark.asyncio
async def test_a_refused_stop_request_falls_through_to_the_kill() -> None:
    proc = _Proc(terminate_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.1)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    await asyncio.wait_for(runner, 5)
    assert proc.killed
    assert proc.returncode == -9


@pytest.mark.asyncio
async def test_a_cancel_during_the_drain_after_a_watcher_failed_raises_cancelled() -> None:
    # restart=False: engine shard "b"'s launch raises, so run() drains "a". A cancellation from
    # outside during that drain (a signal only calls stop()) is still owed to the caller.
    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            await proc.waiting.wait()
            raise OSError("no file handles")
        return proc

    sup = Supervisor(
        [_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), restart=False, terminate_grace=0.2
    )
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.terminated.wait(), 5)
    runner.cancel()
    with pytest.raises(asyncio.CancelledError) as caught:
        await asyncio.wait_for(runner, 5)
    assert isinstance(caught.value.__cause__, OSError)
    assert proc.killed


@pytest.mark.asyncio
async def test_a_child_that_outlives_the_kill_does_not_hang_the_drain() -> None:
    # The drain gives up on it after the grace, and says so rather than ending as a clean shutdown.
    proc = _Proc(exit_on_kill=False)

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.1)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    with pytest.raises(RuntimeError, match="still running"):
        await asyncio.wait_for(runner, 5)
    assert proc.killed
    assert proc.returncode is None


@pytest.mark.asyncio
async def test_a_fatal_watcher_exit_is_not_replaced_by_a_cancel_during_the_drain() -> None:
    class _Fatal(BaseException):
        pass

    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            await proc.waiting.wait()
            raise _Fatal
        return proc

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=0.2)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.terminated.wait(), 5)
    runner.cancel()
    with pytest.raises(_Fatal):
        await asyncio.wait_for(runner, 5)
    assert proc.killed


async def _hang_honouring_cancel() -> None:
    await asyncio.Event().wait()


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_launch_that_honours_the_cancel_is_not_exit_3() -> None:
    # Engine shard "b"'s spawn never returns but honours a cancel, as asyncio's own launch does.
    # The drain cancels it, and since no child can remain, the shutdown is clean: exit 0, not 3.
    a = _Proc(exit_on_terminate=True)
    hung = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            hung.set()
            await _hang_honouring_cancel()
        return a

    specs = [_spec("a"), _spec("b", 1)]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(a.waiting.wait(), 5)
    await asyncio.wait_for(hung.wait(), 5)
    sup.stop()  # a stop alone ends run(), the hung launch notwithstanding
    assert await asyncio.wait_for(code, 5) == 0
    assert a.terminated.is_set()
    assert a.returncode == -15
    assert not sup._launches


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_plain_future_launch_that_never_resolves_is_cancelled_and_not_exit_3() -> None:
    pending: list[asyncio.Future[_Proc]] = []

    def spawn(spec: ShardSpec) -> asyncio.Future[_Proc]:
        fut: asyncio.Future[_Proc] = asyncio.get_running_loop().create_future()
        pending.append(fut)
        return fut

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    for _ in range(100):
        if pending:
            break
        await asyncio.sleep(0.01)
    assert pending
    sup.stop()
    assert await asyncio.wait_for(code, 5) == 0
    assert pending[0].cancelled()
    assert not sup._launches


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_launch_that_ignores_the_cancel_past_the_grace_is_exit_3_and_returns() -> None:
    # The launch outlives its cancellation, so its child may exist: exit 3. And supervise must
    # still return rather than wait on the launch.
    a = _Proc(exit_on_terminate=True)
    hung = asyncio.Event()
    release = asyncio.Event()
    late = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            hung.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue  # ignores every cancel
            return late
        return a

    specs = [_spec("a"), _spec("b", 1)]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    try:
        runner = asyncio.create_task(sup.run())
        await asyncio.wait_for(a.waiting.wait(), 5)
        await asyncio.wait_for(hung.wait(), 5)
        runner.cancel()
        with pytest.raises(ShardDrainError, match="still running") as caught:
            await asyncio.wait_for(runner, 5)
        assert "cancelled at shutdown" in str(caught.value)
        assert a.returncode == -15
        # The supervisor still holds the stranded launch, so it is not garbage-collected.
        assert len(sup._launches) == 1
    finally:
        release.set()  # let the launch end, so the test leaves no pending task behind
    await asyncio.wait_for(asyncio.gather(*sup._launches), 5)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_launch_that_ignores_the_cancel_past_the_grace_exits_3() -> None:
    release = asyncio.Event()
    hung = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        hung.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                continue
        return _Proc(exit_on_terminate=True)

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    try:
        code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
        await asyncio.wait_for(hung.wait(), 5)
        sup.stop()
        assert await asyncio.wait_for(code, 5) == 3
    finally:
        release.set()
    await asyncio.wait_for(asyncio.gather(*sup._launches), 5)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_run_refuses_to_start_while_a_launch_from_an_earlier_run_is_pending() -> None:
    release = asyncio.Event()
    hung = asyncio.Event()
    proc = _Proc(exit_on_terminate=True)

    async def spawn(spec: ShardSpec) -> _Proc:
        hung.set()
        while not release.is_set():
            try:
                await release.wait()
            except asyncio.CancelledError:
                continue
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.1)
    try:
        runner = asyncio.create_task(sup.run())
        await asyncio.wait_for(hung.wait(), 5)
        sup.stop()
        with pytest.raises(ShardDrainError):
            await asyncio.wait_for(runner, 5)
        # The next run would blame itself for the old launch, so it refuses instead.
        with pytest.raises(RuntimeError, match="still pending"):
            await asyncio.wait_for(sup.run(), 5)
    finally:
        release.set()
    await asyncio.wait_for(asyncio.gather(*sup._launches), 5)
    # Once the old launch has ended, a run starts, and stops cleanly.
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    await asyncio.wait_for(runner, 5)
    assert sup.drain_failure is None


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_launch_returning_within_the_grace_gets_the_graceful_stop() -> None:
    proc = _Proc(exit_on_terminate=True)
    hung = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        hung.set()
        await asyncio.sleep(0.05)
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=5.0)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(hung.wait(), 5)
    sup.stop()
    assert await asyncio.wait_for(code, 5) == 0
    assert proc.terminated.is_set()
    assert not proc.killed


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_child_a_launch_returns_after_its_cancel_is_killed_and_waited() -> None:
    late = _Proc()
    hung = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        hung.set()
        try:
            await asyncio.Event().wait()
        except asyncio.CancelledError:
            await asyncio.sleep(0.02)  # a spawn that finishes its fork despite the cancel
        return late

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.1)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(hung.wait(), 5)
    runner.cancel()
    # The kill ended it, so no child remains and this is not a drain failure.
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(runner, 5)
    assert late.killed
    assert late.waiting.is_set()
    assert late.returncode == -9
    assert not late.terminated.is_set()
    assert not sup._launches


@pytest.mark.asyncio
async def test_a_failed_drain_exits_3_not_the_crash_loop_code() -> None:
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    assert await asyncio.wait_for(code, 5) == 3


async def _no_wait(delay: float) -> None:
    pass


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_some_engine_shards_tripped_and_a_failed_drain_exits_3() -> None:
    # Engine shard "a" trips the crash-loop breaker; "b" stays up and cannot be stopped. The drain
    # failure's 3 is what the caller gets, with the crash loop still logged.
    stuck = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "a":
            crash = _Proc()
            crash._finish(1)
            return crash
        return stuck

    specs = [_spec("a"), _spec("b", 1)]
    sup = Supervisor(
        specs, spawn=_spawner(spawn), terminate_grace=0.1, crash_loop_limit=1, sleep=_no_wait
    )
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(stuck.waiting.wait(), 5)
    for _ in range(100):
        if sup.crash_looped:
            break
        await asyncio.sleep(0.01)
    assert sup.crash_looped == {"a"}
    sup.stop()
    assert await asyncio.wait_for(code, 5) == 3


@pytest.mark.asyncio
async def test_a_fatal_watcher_exit_propagates_even_when_the_drain_fails() -> None:
    class _Fatal(BaseException):
        pass

    stuck = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            await stuck.waiting.wait()
            raise _Fatal
        return stuck

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=0.1)
    with pytest.raises(_Fatal) as caught:
        await asyncio.wait_for(sup.run(), 5)
    assert isinstance(caught.value.__cause__, ShardDrainError)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_real_kill_failure_is_the_cause_ahead_of_a_stranded_launch() -> None:
    stuck = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))
    hung = asyncio.Event()
    release = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            hung.set()
            while not release.is_set():
                try:
                    await release.wait()
                except asyncio.CancelledError:
                    continue
        return stuck

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=0.1)
    try:
        runner = asyncio.create_task(sup.run())
        await asyncio.wait_for(stuck.waiting.wait(), 5)
        await asyncio.wait_for(hung.wait(), 5)
        runner.cancel()
        with pytest.raises(ShardDrainError, match="2 engine shard") as caught:
            await asyncio.wait_for(runner, 5)
        assert isinstance(caught.value.__cause__, PermissionError)
    finally:
        release.set()
    await asyncio.wait_for(asyncio.gather(*sup._launches), 5)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_launch_raising_a_fatal_exit_mid_drain_still_drains_every_child() -> None:
    # Finding 1: engine shard "b"'s launch raises a BaseException while the drain settles it.
    # The drain must still force "a", which ignores the stop request, record "b" as stranded,
    # and only then raise the fatal exit.
    class _Fatal(BaseException):
        pass

    a = _Proc()
    hung = asyncio.Event()
    go = asyncio.Event()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            hung.set()
            await go.wait()
            raise _Fatal
        return a

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=0.2)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(a.waiting.wait(), 5)
    await asyncio.wait_for(hung.wait(), 5)
    sup.stop()
    await asyncio.wait_for(a.terminated.wait(), 5)
    go.set()
    with pytest.raises(_Fatal):
        await asyncio.wait_for(runner, 5)
    assert a.killed
    assert a.returncode == -9
    assert sup.drain_failure is not None
    assert "raised" in str(sup.drain_failure)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_drain_cut_short_by_a_cancel_of_its_own_task_exits_3() -> None:
    # Finding 2: asyncio.run's teardown cancels every task, the drain's own included. The child
    # that ignored its stop request is still running, so the exit is 3, not a clean 0.
    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=5.0)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(proc.waiting.wait(), 5)
    sup.stop()
    await asyncio.wait_for(proc.terminated.wait(), 5)
    drains = [t for t in asyncio.all_tasks() if t.get_coro().__qualname__ == "Supervisor._drain"]  # type: ignore[union-attr]
    assert len(drains) == 1
    drains[0].cancel()
    assert await asyncio.wait_for(code, 5) == 3
    assert proc.returncode is None


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_cancelled_runner_after_a_failed_drain_exits_3() -> None:
    # The outcome is read from the supervisor, so how run() ended does not decide the code.
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.1)
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(proc.waiting.wait(), 5)
    for task in asyncio.all_tasks():
        if task.get_name() == "supervisor":
            task.cancel()
    assert await asyncio.wait_for(code, 5) == 3


def test_a_non_finite_terminate_grace_is_refused() -> None:
    with pytest.raises(ValueError, match="terminate_grace"):
        Supervisor([_spec("default")], terminate_grace=float("inf"))


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_fatal_watcher_exit_is_not_replaced_when_the_drain_task_is_cancelled() -> None:
    # The drain's own task is cancelled, as asyncio.run's teardown does, while it waits out the
    # grace on a child that ignored its stop request. The watcher's fatal exit still propagates,
    # not the drain's CancelledError.
    class _Fatal(BaseException):
        pass

    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        if spec.shard == "b":
            await proc.waiting.wait()
            raise _Fatal
        return proc

    sup = Supervisor([_spec("a"), _spec("b", 1)], spawn=_spawner(spawn), terminate_grace=5.0)
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.terminated.wait(), 5)
    drains = [t for t in asyncio.all_tasks() if t.get_coro().__qualname__ == "Supervisor._drain"]  # type: ignore[union-attr]
    assert len(drains) == 1
    drains[0].cancel()
    with pytest.raises(_Fatal):
        await asyncio.wait_for(runner, 5)
    assert proc.returncode is None


# BACKLOG #5894, remainder: a shutdown signal only calls Supervisor.stop(), so a second signal
# during the drain repeats the request instead of cutting the drain. The Windows case is driven
# through a real asyncio.run, as `supervise` runs, with the loop's add_signal_handler refusing as
# a Windows event loop's does. raise_signal runs the handler on this, the main, thread.


def _save_signals() -> dict[signal.Signals, object]:
    """Every handler the code under test may replace on the Windows path, so a test that fails
    before the code's own undo runs still leaves none pointing at a closed loop."""
    return {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}


def _restore_signals(saved: dict[signal.Signals, object]) -> None:
    for sig, handler in saved.items():
        signal.signal(sig, handler)  # type: ignore[arg-type]


def _windows_like_loop() -> asyncio.AbstractEventLoop:
    loop = asyncio.new_event_loop()

    def refuse(*args: object, **kwargs: object) -> None:
        raise NotImplementedError

    loop.add_signal_handler = refuse  # type: ignore[method-assign]
    return loop


def _two_ctrl_c_during_the_drain(
    proc: _Proc, grace: float, handlers: list[object] | None = None
) -> int | BaseException:
    """Run ``_run_supervisor`` under ``asyncio.run``, send Ctrl-C, then a second one once the drain
    has asked the child to stop. Return the exit code, or what escaped ``asyncio.run``. When given
    ``handlers``, it gets the SIGINT handler from before and after ``_run_supervisor``."""
    previous = _save_signals()
    specs = [_spec("default")]

    async def main() -> int:
        async def spawn(spec: ShardSpec) -> _Proc:
            return proc

        sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=grace)

        async def operator() -> None:
            await proc.waiting.wait()
            signal.raise_signal(signal.SIGINT)
            await proc.terminated.wait()
            signal.raise_signal(signal.SIGINT)

        ctrl_c = asyncio.create_task(operator())
        before = signal.getsignal(signal.SIGINT)
        try:
            return await _run_supervisor(sup, specs, install_signal_handlers=True)
        finally:
            ctrl_c.cancel()
            if handlers is not None:
                handlers.extend([before, signal.getsignal(signal.SIGINT)])

    try:
        return asyncio.run(main(), loop_factory=_windows_like_loop)
    except BaseException as exc:  # noqa: BLE001 - the escape is the defect under test
        return exc
    finally:
        _restore_signals(previous)


@pytest.mark.timeout(30)
def test_a_second_ctrl_c_on_windows_during_the_drain_still_forces_the_child() -> None:
    proc = _Proc()  # ignores the stop request, so the drain waits out the grace, then kills
    assert _two_ctrl_c_during_the_drain(proc, grace=0.3) == 0
    assert proc.killed
    assert proc.returncode == -9


@pytest.mark.timeout(30)
def test_a_second_ctrl_c_on_windows_during_a_failed_drain_keeps_exit_3() -> None:
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))
    assert _two_ctrl_c_during_the_drain(proc, grace=0.3) == 3
    assert proc.killed


@pytest.mark.timeout(30)
def test_the_windows_stop_handler_is_removed_once_the_supervisor_returns() -> None:
    handlers: list[object] = []
    proc = _Proc(exit_on_terminate=True)
    assert _two_ctrl_c_during_the_drain(proc, grace=0.3, handlers=handlers) == 0
    # asyncio.run's own SIGINT handler is back once the supervisor has returned.
    assert len(handlers) == 2
    assert handlers[0] is handlers[1]


@pytest.mark.skipif(sys.platform == "win32", reason="the loop takes signal handlers on POSIX only")
@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_second_sigterm_during_the_drain_still_forces_the_child(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="messagefoundry.pipeline.supervisor")
    proc = _Proc()

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
    loop = asyncio.get_running_loop()
    code = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=True))
    try:
        await asyncio.wait_for(proc.waiting.wait(), 5)
        signal.raise_signal(signal.SIGTERM)
        await asyncio.wait_for(proc.terminated.wait(), 5)
        signal.raise_signal(signal.SIGTERM)
        assert await asyncio.wait_for(code, 5) == 0
        assert proc.killed
        # The signal asked for a stop; it did not cancel the supervisor.
        assert "shutdown signal while draining" in caplog.text
        assert "supervise: shutting down" not in caplog.text
    finally:
        for sig in (signal.SIGINT, signal.SIGTERM):
            loop.remove_signal_handler(sig)
        code.cancel()


class _HungCrlReload:
    """A CRL reload runner whose stop waits until it is cancelled."""

    def __init__(self) -> None:
        self.stopping = asyncio.Event()

    async def stop(self) -> None:
        self.stopping.set()
        await asyncio.Event().wait()


@pytest.mark.timeout(30)
def test_a_ctrl_c_on_windows_during_the_crl_stop_keeps_the_exit_code() -> None:
    # supervise returns 3 from inside a try whose finally stops the CRL reload. A Ctrl-C there must
    # cut that wait, not cancel the main task, which would lose the 3.
    previous = _save_signals()

    async def main() -> int:
        crl = _HungCrlReload()

        async def operator() -> None:
            await crl.stopping.wait()
            signal.raise_signal(signal.SIGINT)

        ctrl_c = asyncio.create_task(operator())
        try:
            return 3
        finally:
            await _stop_crl_reload(crl, install_signal_handlers=True)  # type: ignore[arg-type]
            ctrl_c.cancel()

    try:
        outcome: int | BaseException = asyncio.run(main(), loop_factory=_windows_like_loop)
    except BaseException as exc:  # noqa: BLE001 - the escape is the defect under test
        outcome = exc
    finally:
        _restore_signals(previous)
    assert outcome == 3


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_signal_between_the_phases_lets_the_crl_stop_run(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # The supervisor has returned, so its phase declines the signal. The CRL stop must still run
    # its body, not be cancelled before its first step, and nothing may claim a cut.
    class _QuickCrlReload:
        def __init__(self) -> None:
            self.stopping = asyncio.Event()
            self.stopped = False

        async def stop(self) -> None:
            self.stopping.set()
            await asyncio.sleep(0)
            self.stopped = True

    route = _ShutdownRoute()
    route.enter(lambda: False)
    route.fire()
    route.leave()
    crl = _QuickCrlReload()
    await asyncio.wait_for(_stop_crl_reload(crl, True, route=route), 5)  # type: ignore[arg-type]
    assert crl.stopping.is_set()
    assert crl.stopped
    assert "cut the wait for the CRL reload" not in caplog.text
    # A further signal, during a stop that hangs, still cuts it.
    hung = _HungCrlReload()
    stopping = asyncio.create_task(_stop_crl_reload(hung, True, route=route))  # type: ignore[arg-type]
    await asyncio.wait_for(hung.stopping.wait(), 5)
    route.fire()
    await asyncio.wait_for(stopping, 5)
    assert "cut the wait for the CRL reload" in caplog.text


def test_a_handler_not_installed_from_python_is_restored_as_the_default() -> None:
    previous = _save_signals()

    def ours(signum: int, frame: object) -> None:
        pass

    try:
        signal.signal(signal.SIGINT, ours)
        _restore_signal(signal.SIGINT, ours, None)
        assert signal.getsignal(signal.SIGINT) is signal.SIG_DFL
    finally:
        _restore_signals(previous)


# BACKLOG #5894, round 2 (decided under the owner's delegation of 2026-11-29): the three review
# findings parked on builder/b20022-supervisor, the bounded executor teardown, and a logged line
# for every extra stop signal. No count of signals ends the process sooner.


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_signal_already_queued_when_the_crl_stop_begins_does_not_skip_it(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # Finding 1: a signal the loop has queued, but not yet run, when the CRL stop begins runs
    # after the stop's cut is in place and before the stop task's first step. Acting on it would
    # cancel the stop before the runner's stop ran at all.
    caplog.set_level(logging.INFO, logger="messagefoundry.pipeline.supervisor")

    class _QuickCrlReload:
        def __init__(self) -> None:
            self.stopped = False

        async def stop(self) -> None:
            await asyncio.sleep(0)
            self.stopped = True

    route = _ShutdownRoute()
    asyncio.get_running_loop().call_soon(route.fire)
    crl = _QuickCrlReload()
    await asyncio.wait_for(_stop_crl_reload(crl, True, route=route), 5)  # type: ignore[arg-type]
    assert crl.stopped
    assert "cut the wait for the CRL reload" not in caplog.text
    assert "before the CRL reload's stop began" in caplog.text


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_an_outside_cancel_is_raised_once_the_drain_ends_not_turned_into_exit_0() -> None:
    # Finding 2: a cancellation of the task running _run_supervisor, such as a wait_for timeout,
    # is the caller's. It used to come back as exit 0, a clean shutdown.
    proc = _Proc(exit_on_terminate=True)

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
    task = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(proc.waiting.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    # The drain still ran to its end before the cancellation was raised.
    assert proc.terminated.is_set()
    assert proc.returncode == -15


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_an_outside_cancel_after_a_failed_drain_still_returns_3() -> None:
    # A failed drain outranks the cancellation, as Supervisor.run ranks the two: a child may be
    # running, and only exit 3 says so.
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
    task = asyncio.create_task(_run_supervisor(sup, specs, install_signal_handlers=False))
    await asyncio.wait_for(proc.waiting.wait(), 5)
    task.cancel()
    assert await asyncio.wait_for(task, 5) == 3


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_exit_3_withdraws_no_cancel_request() -> None:
    # As on origin/main: returning 3 leaves every cancel request pending, so a timeout or TaskGroup
    # around the call withdraws its own and still reads any other.
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)

    async def run() -> tuple[int, int]:
        code = await _run_supervisor(sup, specs, install_signal_handlers=False)
        current = asyncio.current_task()
        assert current is not None
        return code, current.cancelling()

    task = asyncio.create_task(run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    task.cancel()
    await asyncio.sleep(0)
    task.cancel()  # a second request, as a timeout and a TaskGroup abort together make
    assert await asyncio.wait_for(task, 5) == (3, 2)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_standalone_crl_stop_whose_install_raises_still_runs_the_stop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from messagefoundry.pipeline import supervisor as supervisor_mod

    class _QuickCrlReload:
        stopped = False

        async def stop(self) -> None:
            self.stopped = True

    def refuse(*args: object) -> None:
        raise _InstallRefused("no handlers")

    monkeypatch.setattr(supervisor_mod, "_install_shutdown_handlers", refuse)
    crl = _QuickCrlReload()
    with pytest.raises(_InstallRefused):
        await _stop_crl_reload(crl, True)  # type: ignore[arg-type]
    # The install's failure does not cancel the runner's stop before its first step.
    assert crl.stopped


class _RecordingCrlReload:
    """Stands in for the CRL reload runner ``supervise`` builds, recording its start and stop."""

    instances: list[_RecordingCrlReload] = []

    def __init__(self, **kwargs: object) -> None:
        self.started = False
        self.stopped = False
        type(self).instances.append(self)

    def start(self) -> None:
        self.started = True

    async def stop(self) -> None:
        self.stopped = True


class _InstallRefused(RuntimeError):
    pass


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_handler_install_that_raises_still_stops_the_crl_runner(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Finding 3: supervise starts the CRL runner, then installs the shutdown handlers. An install
    # that raised there sat outside the try whose finally stops the runner, so the runner was
    # left running past supervise.
    from messagefoundry.pipeline import crl_reload
    from messagefoundry.pipeline import supervisor as supervisor_mod
    from messagefoundry.pipeline.supervisor import supervise
    from tests.test_supervisor import _DISCOVERY

    def refuse(*args: object) -> None:
        raise _InstallRefused("no handlers")

    async def no_refusal(config: str) -> None:
        return None

    monkeypatch.setattr(_RecordingCrlReload, "instances", [])
    monkeypatch.setattr(supervisor_mod, "discover_shard_specs", lambda *a, **k: [_spec("a")])
    monkeypatch.setattr(supervisor_mod, "preflight_shard_config", no_refusal)
    monkeypatch.setattr(crl_reload, "CrlReloadRunner", _RecordingCrlReload)
    monkeypatch.setattr(supervisor_mod, "_install_shutdown_handlers", refuse)
    with pytest.raises(_InstallRefused):
        await asyncio.wait_for(supervise("cfg", install_signal_handlers=True, **_DISCOVERY), 5)
    [runner] = _RecordingCrlReload.instances
    assert runner.started
    assert runner.stopped


@pytest.mark.timeout(30)
def test_each_extra_ctrl_c_on_windows_during_the_drain_is_logged(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="messagefoundry.pipeline.supervisor")
    proc = _Proc()
    assert _two_ctrl_c_during_the_drain(proc, grace=0.3) == 0
    lines = [r.getMessage() for r in caplog.records]
    assert sum("draining the engine shards" in line for line in lines) == 1
    [extra] = [line for line in lines if "shutdown signal while draining" in line]
    assert "the stop has run" in extra and "terminate_grace (0.3s)" in extra
    assert "further signals change nothing" in extra


def test_signals_held_after_the_shards_stopped_are_logged_when_dropped(
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.INFO, logger="messagefoundry.pipeline.supervisor")
    route = _ShutdownRoute()
    route.enter(lambda: False)
    route.fire()
    route.fire()
    route.leave()
    acted: list[bool] = []

    def target() -> bool:
        acted.append(True)
        return True

    route.enter(target, replay=False)
    assert acted == []
    assert "2 shutdown signal(s) after the engine shards stopped" in caplog.text
    route.leave()
    route.fire()  # no phase running, as during asyncio.run's teardown
    assert "after the supervisor stopped" in caplog.text


@pytest.mark.timeout(30)
def test_the_executor_teardown_ends_within_its_bound_while_a_thread_is_blocked(
    caplog: pytest.LogCaptureFixture,
) -> None:
    # asyncio.run waits up to 300 s for its default executor at teardown. supervise's loop runs
    # with one whose wait is bounded, so the loop closes while a worker thread is still blocked.
    import threading
    import time

    from messagefoundry.last_resort import run_guarded
    from messagefoundry.pipeline.supervisor import TeardownBoundedExecutor

    release = threading.Event()
    entered = threading.Event()

    def blocked() -> None:
        entered.set()
        release.wait(timeout=20)

    async def main() -> int:
        asyncio.get_running_loop().run_in_executor(None, blocked)  # abandoned, as a cut CRL pass
        while not entered.is_set():
            await asyncio.sleep(0.01)
        return 3

    def timed(executor: TeardownBoundedExecutor | None) -> float:
        # A timer releases the thread after 2 s, so an unbounded teardown takes about that long.
        release.clear()
        entered.clear()
        timer = threading.Timer(2.0, release.set)
        timer.start()
        try:
            started = time.monotonic()
            assert run_guarded(main(), default_executor=executor) == 3
            return time.monotonic() - started
        finally:
            release.set()
            timer.cancel()

    # CONTROL: with the stock executor, the teardown waits for the blocked thread.
    assert timed(None) >= 1.5
    elapsed = timed(TeardownBoundedExecutor(0.2))
    assert elapsed < 1.5, f"teardown took {elapsed:.1f}s"
    assert "worker-thread call(s) still running" in caplog.text


def test_the_teardown_bound_refuses_a_value_that_is_not_one() -> None:
    from messagefoundry.pipeline.supervisor import TeardownBoundedExecutor

    for bad in (float("nan"), float("inf"), -1.0):
        with pytest.raises(ValueError, match="join_timeout"):
            TeardownBoundedExecutor(bad)


# BACKLOG #5894, round 3 repair: the wave review's regressions against origin/main.


def _failing_drain_supervisor() -> tuple[_Proc, Supervisor, list[ShardSpec]]:
    """A supervisor whose drain fails, so a stop or cancel of it ends in exit 3."""
    proc = _Proc(terminate_error=PermissionError("refused"), kill_error=PermissionError("refused"))

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    specs = [_spec("default")]
    return proc, Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3), specs


async def _swallow_a_cancel() -> None:
    """Leave one cancel request pending on the current task, as an outer scope still unwinding
    does: the cancel is delivered and suppressed, never withdrawn."""
    current = asyncio.current_task()
    assert current is not None
    current.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await asyncio.sleep(0)
    assert current.cancelling() == 1


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_pending_outer_cancel_survives_exit_3_inside_asyncio_timeout() -> None:
    # The timeout expires during the drain, and withdraws its own request on exit. Had exit 3
    # withdrawn that request too, the timeout's withdrawal would take the outer one instead.
    proc, sup, specs = _failing_drain_supervisor()

    async def expire(scope: asyncio.Timeout) -> None:
        await proc.waiting.wait()
        scope.reschedule(asyncio.get_running_loop().time())

    async def run() -> tuple[int, int]:
        current = asyncio.current_task()
        assert current is not None
        await _swallow_a_cancel()
        async with asyncio.timeout(None) as scope:
            expiry = asyncio.create_task(expire(scope))
            code = await _run_supervisor(sup, specs, install_signal_handlers=False)
        await expiry
        return code, current.cancelling()

    # Red at 0fe90ce9b04, where exit 3 withdrew the timeout's request too: (3, 0).
    assert await asyncio.wait_for(run(), 5) == (3, 1)


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_pending_outer_cancel_survives_exit_3_inside_a_task_group() -> None:
    # A failing child aborts the group, which cancels the body's task and withdraws that request
    # on exit. Had exit 3 withdrawn it too, the group's withdrawal would take the outer one.
    proc, sup, specs = _failing_drain_supervisor()
    codes: list[int] = []

    class _ChildFailed(Exception):
        pass

    async def fail_once_running() -> None:
        await proc.waiting.wait()
        raise _ChildFailed

    async def run() -> None:
        await _swallow_a_cancel()
        with contextlib.suppress(ExceptionGroup):
            async with asyncio.TaskGroup() as group:
                group.create_task(fail_once_running())
                codes.append(await _run_supervisor(sup, specs, install_signal_handlers=False))

    task = asyncio.create_task(run())
    await asyncio.wait({task}, timeout=5)
    assert codes == [3]
    # The group finds the outer request still pending, and cancels the task again for it. Red at
    # 0fe90ce9b04, where exit 3 withdrew the group's request, the group's withdrawal then took the
    # outer one, and the task finished as if never cancelled.
    assert task.cancelled()


@pytest.mark.timeout(30)
def test_a_ctrl_c_under_asyncio_runs_own_handler_still_ends_in_an_exit_code() -> None:
    # With install_signal_handlers False, SIGINT keeps asyncio.run's own handler, which turns a
    # Ctrl-C into a cancellation of the main task. That is a shutdown, and ends in a code, as on
    # origin/main. At 0fe90ce9b04 it was raised, and asyncio.run raised KeyboardInterrupt.
    previous = _save_signals()
    proc = _Proc(exit_on_terminate=True)
    specs = [_spec("default")]
    owner: list[bool] = []

    async def main() -> int:
        async def spawn(spec: ShardSpec) -> _Proc:
            return proc

        sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)

        async def operator() -> None:
            await proc.waiting.wait()
            owner.append(_ctrl_c_cancelled_this_loop())
            signal.raise_signal(signal.SIGINT)
            owner.append(_ctrl_c_cancelled_this_loop())

        ctrl_c = asyncio.create_task(operator())
        try:
            return await _run_supervisor(sup, specs, install_signal_handlers=False)
        finally:
            ctrl_c.cancel()

    signal.signal(signal.SIGINT, signal.default_int_handler)  # as a fresh interpreter has it
    try:
        outcome: int | BaseException = asyncio.run(main())
    except BaseException as exc:  # noqa: BLE001 - the escape is the defect under test
        outcome = exc
    finally:
        _restore_signals(previous)
    # CONTROL: the Ctrl-C went to asyncio.run's handler, not to one of the supervisor's.
    assert owner == [False, True]
    assert outcome == 0
    assert proc.terminated.is_set()


async def _run_until_a_timeout_once_the_child_waits(
    sup: Supervisor, specs: list[ShardSpec], proc: _Proc, *, install_signal_handlers: bool
) -> int:
    """``_run_supervisor`` under the caller's own timeout, which expires once the supervisor is
    waiting on ``proc``, so the timeout always lands while a child is up and the drain has one to
    stop. ``asyncio.wait_for`` is this same ``asyncio.timeout`` scope, so the cancellation is the
    one a ``wait_for`` deadline makes. A fixed 0.5 s deadline instead raced the supervisor's
    start: on a loaded runner it could expire before the first spawn, so no child was ever started
    or stopped.

    The scope's initial 10 s deadline is a backstop only, never the expiry a passing run takes. If
    it fires first, as when the supervisor does not wait on ``proc`` within it, this raises an
    AssertionError saying so rather than the TimeoutError the tests expect, well inside their 30 s
    ``pytest-timeout``, which would end the whole worker process instead."""
    expired_on_the_child = False
    try:
        async with asyncio.timeout(10) as deadline:

            async def expire_once_the_child_waits() -> None:
                nonlocal expired_on_the_child
                await proc.waiting.wait()
                if not deadline.expired():  # the backstop may have got there first
                    expired_on_the_child = True
                    deadline.reschedule(asyncio.get_running_loop().time())

            expiry = asyncio.create_task(expire_once_the_child_waits())
            try:
                return await _run_supervisor(
                    sup, specs, install_signal_handlers=install_signal_handlers
                )
            finally:
                expiry.cancel()
    except TimeoutError as timeout:
        if not expired_on_the_child:
            raise AssertionError(
                "the 10 s backstop expired before the supervisor waited on the child"
            ) from timeout
        raise


@pytest.mark.timeout(30)
def test_a_timeout_under_asyncio_runs_own_handler_is_still_raised() -> None:
    # asyncio.run's SIGINT handler is installed, but has taken no Ctrl-C, so the main task's
    # timeout (the asyncio.timeout scope wait_for uses) is the caller's cancellation and comes back
    # as TimeoutError, not exit 0.
    previous = _save_signals()
    proc = _Proc(exit_on_terminate=True)
    specs = [_spec("default")]

    async def main() -> int:
        async def spawn(spec: ShardSpec) -> _Proc:
            return proc

        sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
        return await _run_until_a_timeout_once_the_child_waits(
            sup, specs, proc, install_signal_handlers=False
        )

    signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        with pytest.raises(TimeoutError):
            asyncio.run(main())
    finally:
        _restore_signals(previous)
    assert proc.terminated.is_set()


@pytest.mark.timeout(30)
def test_an_outside_cancel_off_the_main_thread_is_still_raised() -> None:
    # Off the main thread no handler can be installed, asyncio.run's included, so a cancellation
    # there is never a Ctrl-C: the caller's timeout (the asyncio.timeout scope wait_for uses)
    # still comes back as TimeoutError, not exit 0.
    import threading

    proc = _Proc(exit_on_terminate=True)
    specs = [_spec("default")]
    outcome: list[object] = []

    async def main() -> int:
        async def spawn(spec: ShardSpec) -> _Proc:
            return proc

        sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
        return await _run_until_a_timeout_once_the_child_waits(
            sup, specs, proc, install_signal_handlers=True
        )

    def worker() -> None:
        try:
            outcome.append(asyncio.run(main()))
        except BaseException as exc:  # noqa: BLE001 - the outcome is what is under test
            outcome.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    thread.join(20)
    assert not thread.is_alive()
    # The outcome first, so an unexpected exception from the thread is what a failure shows.
    [result] = outcome
    assert isinstance(result, TimeoutError), repr(result)
    assert proc.terminated.is_set()


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_stop_made_before_run_does_not_end_the_next_run() -> None:
    # As on origin/main: run() clears a stop made while no run was active, so the next run starts
    # its shards. Red on the head before this repair, where it started none and returned at once.
    proc = _Proc(exit_on_terminate=True)

    async def spawn(spec: ShardSpec) -> _Proc:
        return proc

    sup = Supervisor([_spec("default")], spawn=_spawner(spawn), terminate_grace=0.3)
    sup.stop()
    runner = asyncio.create_task(sup.run())
    await asyncio.wait_for(proc.waiting.wait(), 5)
    assert not runner.done()
    sup.stop()
    await asyncio.wait_for(runner, 5)
    assert proc.terminated.is_set()


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_signal_before_the_run_task_starts_ends_it_with_exit_0() -> None:
    # A signal that lands after _run_supervisor made the run task but before its first step must
    # still end it, though run() clears a stop when it starts: the unstarted task is cancelled, as
    # on main. A cancel request already pending on the task running _run_supervisor does not make
    # that read as the caller's.
    spawned: list[ShardSpec] = []

    async def spawn(spec: ShardSpec) -> _Proc:
        spawned.append(spec)
        return _Proc(exit_on_terminate=True)

    specs = [_spec("default")]
    sup = Supervisor(specs, spawn=_spawner(spawn), terminate_grace=0.3)
    route = _ShutdownRoute()

    async def run() -> tuple[int, int]:
        current = asyncio.current_task()
        assert current is not None
        # A stale request on this task, the one _run_supervisor runs in, as an outer scope can
        # leave.
        await _swallow_a_cancel()
        # Queued before the call below, which makes the run task and enters the phase before it
        # yields, so this runs ahead of the run task's first step, queued after it.
        asyncio.get_running_loop().call_soon(route.fire)
        code = await _run_supervisor(sup, specs, install_signal_handlers=False, route=route)
        return code, current.cancelling()

    # Read against no baseline, the stale request would be the caller's, and be raised.
    assert await asyncio.wait_for(run(), 5) == (0, 1)
    assert spawned == []


@pytest.mark.timeout(30)
@pytest.mark.asyncio
async def test_a_crl_stop_error_after_a_failed_install_is_retrieved_and_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    from messagefoundry.pipeline import supervisor as supervisor_mod

    class _FailingCrlReload:
        async def stop(self) -> None:
            raise ValueError("detail-not-logged")

    def refuse(*args: object) -> None:
        raise _InstallRefused("no handlers")

    monkeypatch.setattr(supervisor_mod, "_install_shutdown_handlers", refuse)
    caplog.set_level(logging.WARNING, logger="messagefoundry.pipeline.supervisor")
    with pytest.raises(_InstallRefused):
        await _stop_crl_reload(_FailingCrlReload(), True)  # type: ignore[arg-type]
    [line] = [
        r.getMessage() for r in caplog.records if "CRL reload's stop failed" in r.getMessage()
    ]
    assert line.endswith(": ValueError")
    assert "detail-not-logged" not in caplog.text
