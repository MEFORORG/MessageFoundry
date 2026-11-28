# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A RegistryRunner.start cancelled mid-start tears down what it built (BACKLOG #5705).

The runner half of orphan branch b628/w-first-load; its engine first-load half is not here."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.pipeline.wiring_runner as wiring_runner
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import load_config
from messagefoundry.pipeline.engine import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner, TeardownReason
from tests.test_cluster_graph_gating import _minimal_graph as _graph


async def _engine(tmp_path: Path) -> Engine:
    return await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
    )


def _hold_start(monkeypatch: pytest.MonkeyPatch) -> asyncio.Event:
    """Park every start just after it built its outbound, so a cancel lands mid-start."""
    reached = asyncio.Event()
    real = RegistryRunner._start_outbound

    async def held(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        await real(self, *args, **kwargs)
        reached.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(RegistryRunner, "_start_outbound", held)
    return reached


def _failing_teardown(monkeypatch: pytest.MonkeyPatch) -> None:
    real = RegistryRunner._teardown_unsafe
    calls = 0

    async def failing(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("a source stop failed")
        await real(self, *args, **kwargs)

    monkeypatch.setattr(RegistryRunner, "_teardown_unsafe", failing)


async def test_a_cancelled_start_tears_down_what_it_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _engine(tmp_path)
    runner = eng.add_registry(load_config(cfg))
    reached = _hold_start(monkeypatch)
    task = asyncio.create_task(runner.start())
    await asyncio.wait_for(reached.wait(), 5)
    assert runner._destinations and runner._inflight_watch is not None
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 10)
    try:
        assert task.cancelled()
        assert not runner._destinations
        assert runner._inflight_watch is None
        assert runner.running is False
        assert runner.start_cancel_unwound is True
    finally:
        await eng.stop()


async def test_a_failed_cancel_teardown_still_ends_in_the_cancel(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _engine(tmp_path)
    runner = eng.add_registry(load_config(cfg))
    reached = _hold_start(monkeypatch)
    _failing_teardown(monkeypatch)
    task = asyncio.create_task(runner.start())
    await asyncio.wait_for(reached.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 10)
    try:
        assert task.cancelled()
        assert runner.start_cancel_unwound is False
    finally:
        await runner._teardown_unsafe(TeardownReason.SHUTDOWN)
        await eng.stop()


async def test_a_teardown_that_absorbs_one_cut_does_not_outlive_the_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The connection-event flush absorbs a cancel. A teardown left running past the lock's
    release would overlap engine.stop()'s own."""
    monkeypatch.setattr(wiring_runner, "_CANCELLED_STOP_GRACE_SECONDS", 0.05)
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _engine(tmp_path)
    runner = eng.add_registry(load_config(cfg))
    reached = _hold_start(monkeypatch)
    real = RegistryRunner._teardown_unsafe
    ended = asyncio.Event()
    calls = 0

    async def absorbing(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls > 1:
            await real(self, *args, **kwargs)
            return
        try:
            try:  # noqa: SIM105
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                pass  # as the flush does
            await asyncio.Event().wait()  # the next phase hangs until it is cut
        finally:
            ended.set()

    monkeypatch.setattr(RegistryRunner, "_teardown_unsafe", absorbing)
    task = asyncio.create_task(runner.start())
    await asyncio.wait_for(reached.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 5)
    try:
        assert ended.is_set(), "the teardown was still running after the start returned"
        assert runner.start_cancel_unwound is False
    finally:
        await eng.stop()


async def test_a_teardown_that_ignores_every_cut_refuses_a_later_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It keeps running after the start returns, so a start built under it would be cleared."""
    monkeypatch.setattr(wiring_runner, "_CANCELLED_STOP_GRACE_SECONDS", 0.05)
    monkeypatch.setattr(wiring_runner, "_CONN_EVENT_FLUSH_GRACE", 0.05)
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _engine(tmp_path)
    runner = eng.add_registry(load_config(cfg))
    reached = _hold_start(monkeypatch)
    real = RegistryRunner._teardown_unsafe
    release = asyncio.Event()
    calls = 0

    async def deaf(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            while not release.is_set():
                try:  # noqa: SIM105
                    await release.wait()
                except asyncio.CancelledError:
                    pass  # ignores every cut
        await real(self, *args, **kwargs)

    monkeypatch.setattr(RegistryRunner, "_teardown_unsafe", deaf)
    task = asyncio.create_task(runner.start())
    await asyncio.wait_for(reached.wait(), 5)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 10)
    try:
        stuck = runner._stuck_start_teardown
        assert stuck is not None and not stuck.done()
        assert runner.start_cancel_unwound is False
        with pytest.raises(RuntimeError, match="still running"):
            await asyncio.wait_for(runner.start(), 5)
        assert runner.running is False
        release.set()
        await asyncio.wait_for(stuck, 5)
        assert not runner._destinations
    finally:
        release.set()
        await eng.stop()


async def test_a_coalesced_second_cancel_skips_the_uncut_wait(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two cancels before the start wakes mean cut at once, not the full grace first."""
    monkeypatch.setattr(wiring_runner, "_CANCELLED_STOP_GRACE_SECONDS", 0.4)
    cfg = tmp_path / "cfg"
    _graph(cfg, tmp_path)
    eng = await _engine(tmp_path)
    runner = eng.add_registry(load_config(cfg))
    reached = _hold_start(monkeypatch)
    release = asyncio.Event()

    entered = asyncio.Event()

    async def slow(self: RegistryRunner, *args: Any, **kwargs: Any) -> None:
        entered.set()
        await release.wait()

    monkeypatch.setattr(RegistryRunner, "_teardown_unsafe", slow)
    task = asyncio.create_task(runner.start())
    await asyncio.wait_for(reached.wait(), 5)
    loop = asyncio.get_running_loop()
    task.cancel()
    task.cancel()
    began = loop.time()
    with pytest.raises(asyncio.CancelledError):
        await asyncio.wait_for(task, 10)
    try:
        # One cut round of a quarter grace, never the 0.4 s + flush-grace uncut wait.
        assert loop.time() - began < 1.0
        assert entered.is_set(), "the teardown was cut before it began"
    finally:
        release.set()
        monkeypatch.undo()
        await eng.stop()
