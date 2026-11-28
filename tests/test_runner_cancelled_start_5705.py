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


async def _engine(tmp_path: Path, **kwargs: Any) -> Engine:
    return await Engine.create(
        tmp_path / "e.db",
        poll_interval=0.02,
        egress_settings=EgressSettings(deny_by_default=False),
        **kwargs,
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
        await task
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
        await task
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
        assert not runner._pending_source_stops
        assert runner.start_cancel_unwound is False
    finally:
        await eng.stop()
