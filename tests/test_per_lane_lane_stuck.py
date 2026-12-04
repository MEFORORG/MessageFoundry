# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A per-lane worker whose loop faults on every pass pages ``lane_stuck`` (BACKLOG #6785).

The pooled dispatcher bounds a persistent zero-progress fault: ``infra_fault_policy = stop`` STOPs
the lane, and ``retry_forever`` raises one ``lane_stuck``. A per-lane worker (``claim_mode =
per_lane``, or a pooled UNORDERED outbound's own delivery worker) had neither. Its except arm
re-pends the claimed rows, which undoes the claim's ``attempts`` charge, and retries at a fixed
backoff for as long as the fault lasts, while its log lines back off on the #1844 schedule. Nothing
paged it: the re-pended rows are pending, so the in-flight watch does not see them either.

Now the worker raises one ``lane_stuck`` per fault run, once the run has lasted the wall clock the
pooled path takes to reach ``infra_fault_stop_after`` faults at its capped backoff.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner

_WORKERS = ["_router_worker", "_transform_worker", "_response_worker", "_delivery_worker"]


@pytest.fixture
def fast_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.001)
    monkeypatch.setattr(wiring_runner, "_LANE_ERROR_BACKOFF_SECONDS", 0.001)  # the stuck horizon
    monkeypatch.setattr(wiring_runner, "_FAULT_RUN_QUIET_SECONDS", 0.3)
    monkeypatch.setattr(wiring_runner, "_BUILDUP_CHECK_INTERVAL", float("inf"))  # no store reads


class _OutageStore:
    """Every claim raises while ``down``; otherwise it returns no work."""

    def __init__(self) -> None:
        self.down = True
        self.calls = 0

    def _tick(self) -> None:
        self.calls += 1
        if self.down:
            raise RuntimeError("simulated store outage: database is locked")

    async def claim_ready(self, **kwargs: Any) -> list[Any]:
        self._tick()
        return []

    async def claim_next_fifo(self, *args: Any, **kwargs: Any) -> Any:
        self._tick()
        return None

    async def claim_next_fifo_batch(self, *args: Any, **kwargs: Any) -> list[Any]:
        self._tick()
        return []


class _Pages:
    """An alert sink that records ``lane_stuck`` and nothing else."""

    def __init__(self, *, raises: bool = False) -> None:
        self.stuck: list[tuple[str, str]] = []
        self.raises = raises

    def lane_stuck(self, name: str, *, detail: str) -> None:
        self.stuck.append((name, detail))
        if self.raises:
            raise RuntimeError("sink down")

    def __getattr__(self, name: str) -> Any:
        return lambda *a, **k: None


def _runner(store: Any, sink: Any, *, stop_after: int, cap: float = 60.0) -> RegistryRunner:
    runner = RegistryRunner(
        Registry(),
        store,
        poll_interval=0.001,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
        alert_sink=sink,
        infra_fault_stop_after=stop_after,
        infra_fault_backoff_cap=cap,
    )
    runner._running = True
    return runner


async def _until(predicate: Any, timeout: float = 5.0) -> None:
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not predicate():
        if loop.time() > deadline:
            raise AssertionError("condition not met within timeout")
        await asyncio.sleep(0.005)


async def _stop(runner: RegistryRunner, task: asyncio.Future[None]) -> None:
    runner._stop.set()
    for ev in (runner._work, runner._ingress_work, runner._routed_work, runner._response_work):
        ev.set()
    task.cancel()
    await asyncio.gather(task, return_exceptions=True)


@pytest.mark.parametrize("worker_attr", _WORKERS)
async def test_a_persistent_fault_pages_lane_stuck_once_per_run(
    worker_attr: str, fast_worker: None
) -> None:
    store, sink = _OutageStore(), _Pages()
    runner = _runner(store, sink, stop_after=3)
    task = asyncio.ensure_future(getattr(runner, worker_attr)("IB"))
    try:
        await _until(lambda: bool(sink.stuck))
        calls = store.calls
        await _until(lambda: store.calls > calls + 20)  # many more faults in the same run
        assert len(sink.stuck) == 1, "paged more than once in one fault run"
        name, detail = sink.stuck[0]
        assert name == "IB"
        assert "RuntimeError" in detail
        assert "database is locked" not in detail  # counts and a type name, never the text

        # The store heals, the run closes on quiet, and a second outage pages again.
        store.down = False
        await asyncio.sleep(0.5)
        assert len(sink.stuck) == 1
        store.down = True
        await _until(lambda: len(sink.stuck) == 2)
    finally:
        await _stop(runner, task)


async def test_a_short_fault_run_pages_nothing(fast_worker: None) -> None:
    """The horizon is wall clock, not a fault count: a blip far shorter than it pages nothing."""
    store, sink = _OutageStore(), _Pages()
    runner = _runner(store, sink, stop_after=20, cap=60.0)  # a horizon of minutes, even at 1 ms
    task = asyncio.ensure_future(runner._router_worker("IB"))
    try:
        await _until(lambda: store.calls > 50)
    finally:
        await _stop(runner, task)
    assert sink.stuck == []


async def test_a_sink_that_raises_does_not_kill_the_worker(fast_worker: None) -> None:
    store, sink = _OutageStore(), _Pages(raises=True)
    runner = _runner(store, sink, stop_after=2)
    task = asyncio.ensure_future(runner._delivery_worker("IB"))
    try:
        await _until(lambda: bool(sink.stuck))
        calls = store.calls
        await _until(lambda: store.calls > calls + 5)
        assert not task.done()
    finally:
        await _stop(runner, task)


def test_the_horizon_is_the_pooled_paths_wall_clock() -> None:
    # 1 + 2 + 4 + 8 + 16 + 32 + 60 * 4, the backoff the pooled path waits through to its tenth fault.
    assert wiring_runner._stuck_horizon_seconds(10, 60.0) == pytest.approx(303.0)
    assert wiring_runner._stuck_horizon_seconds(1, 60.0) == pytest.approx(1.0)
