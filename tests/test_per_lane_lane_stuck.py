# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A per-lane worker stuck on a fault with its rows held pages ``lane_stuck`` (BACKLOG #6785).

The pooled dispatcher bounds a persistent zero-progress fault: ``infra_fault_policy = stop`` STOPs
the lane, and ``retry_forever`` raises one ``lane_stuck``. A per-lane worker (``claim_mode =
per_lane``, or a pooled UNORDERED outbound's own delivery worker) had neither. Its except arm
re-pends the claimed rows, which undoes the claim's ``attempts`` charge, and retries at a fixed
backoff for as long as the fault lasts, while its log lines back off on the #1844 schedule. Nothing
paged it: the re-pended rows are pending, so the in-flight watch does not see them either.

Now the worker keeps the pooled path's zero-progress streak. A fault with rows held adds to it, and
a pass that resolves its rows resets it. It pages once per streak, when the streak has lasted the
wall clock the pooled path takes to reach ``infra_fault_stop_after`` faults at its capped backoff.
A failed claim, with no rows held, is a claimer-level fault, which pages no lane, as on the pooled
path.
"""

from __future__ import annotations

import asyncio
import time
from typing import Any

import pytest

from messagefoundry.config.models import OrderingMode
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import Stage
from messagefoundry.store.store import OutboxItem

_WORKERS = [
    ("_router_worker", "_process_ingress_item", Stage.INGRESS.value),
    ("_transform_worker", "_process_routed_batch", Stage.ROUTED.value),
    ("_response_worker", "_process_response_item", Stage.RESPONSE.value),
    ("_delivery_worker", "_process_delivery_item", Stage.OUTBOUND.value),
]


@pytest.fixture
def fast_worker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.001)
    monkeypatch.setattr(wiring_runner, "_LANE_ERROR_BACKOFF_SECONDS", 0.001)  # the stuck horizon
    monkeypatch.setattr(wiring_runner, "_FAULT_RUN_QUIET_SECONDS", 0.4)
    monkeypatch.setattr(wiring_runner, "_BUILDUP_CHECK_INTERVAL", float("inf"))  # no store reads


def _row(row_id: str, stage: str) -> OutboxItem:
    return OutboxItem(
        id=row_id,
        message_id=f"msg-{row_id}",
        channel_id="IB",
        destination_name="OB",
        payload="MSH|^~\\&|A|B|C|D|20260101||ADT^A01|M6785|P|2.5.1\r",
        attempts=1,
        stage=stage,
    )


class _LaneStore:
    """Every claim hands out a row, so a fault in the body is a fault with rows held; or, while
    ``claims_down``, every claim raises, a fault with none held."""

    def __init__(self, stage: str, *, unordered: bool = False, batch: bool = False) -> None:
        self.stage = stage
        self.unordered = unordered
        self.batch = batch  # claim_ready hands out [good, poison]: progress, then a held fault
        self.claims = 0
        self.claims_down = False

    def _next(self) -> OutboxItem:
        self.claims += 1
        if self.claims_down:
            raise RuntimeError("simulated store outage: database is locked")
        if self.unordered and self.claims % 2 == 0:
            return _row(f"good-{self.claims}", self.stage)
        return _row("poison", self.stage)

    async def claim_next_fifo(self, *a: Any, **k: Any) -> OutboxItem:
        await asyncio.sleep(0)
        return self._next()

    async def claim_ready(self, **k: Any) -> list[OutboxItem]:
        await asyncio.sleep(0)
        if self.batch:
            return [_row(f"good-{self.claims}", self.stage), self._next()]
        return [self._next()]

    async def reschedule_claimed(self, ids: Any, next_attempt_at: float, now: Any = None) -> None:
        return None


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


def _runner(store: Any, sink: Any, *, stop_after: int) -> RegistryRunner:
    runner = RegistryRunner(
        Registry(),
        store,
        poll_interval=0.001,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
        alert_sink=sink,
        infra_fault_stop_after=stop_after,
    )
    runner._running = True
    return runner


def _poison_body(
    runner: RegistryRunner, body_attr: str, monkeypatch: pytest.MonkeyPatch
) -> dict[str, Any]:
    """The worker's body raises on the poison row while ``state['down']``; every other call
    resolves its row."""
    state: dict[str, Any] = {"down": True, "faults": 0}

    async def body(*a: Any, **k: Any) -> Any:
        items = [x for x in a if isinstance(x, OutboxItem)]
        items += [x for arg in a if isinstance(arg, list) for x in arg]  # the routed batch
        if state["down"] and any(it.id == "poison" for it in items):
            state["faults"] += 1
            raise RuntimeError("simulated fault after the claim committed")
        if body_attr == "_process_routed_batch":
            return False  # the batch body's "do not halt"
        return (wiring_runner._ItemOutcome.PROCESSED, None)

    monkeypatch.setattr(runner, body_attr, body)
    return state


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


@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _WORKERS)
async def test_a_stuck_head_pages_lane_stuck_once_per_streak(
    worker_attr: str,
    body_attr: str,
    stage: str,
    monkeypatch: pytest.MonkeyPatch,
    fast_worker: None,
) -> None:
    store, sink = _LaneStore(stage), _Pages()
    runner = _runner(store, sink, stop_after=3)
    state = _poison_body(runner, body_attr, monkeypatch)
    task = asyncio.ensure_future(getattr(runner, worker_attr)("IB"))
    try:
        await _until(lambda: bool(sink.stuck))
        seen = state["faults"]
        await _until(lambda: state["faults"] > seen + 10)  # many more faults, no progress
        assert len(sink.stuck) == 1, "paged more than once in one streak"
        name, detail = sink.stuck[0]
        assert name == "IB"
        assert "RuntimeError" in detail
        assert "claim committed" not in detail  # counts and a type name, never the text

        # The row resolves, which is progress and ends the streak; a new stuck head pages again.
        state["down"] = False
        claims = store.claims
        await _until(lambda: store.claims > claims + 3)
        state["down"] = True
        await _until(lambda: len(sink.stuck) == 2)
    finally:
        await _stop(runner, task)


async def test_a_failed_claim_pages_no_lane(
    monkeypatch: pytest.MonkeyPatch, fast_worker: None
) -> None:
    """A shared store outage fails every worker's claim, with no rows held: a claimer-level fault,
    which would otherwise page every lane at once."""
    store, sink = _LaneStore(Stage.INGRESS.value), _Pages()
    store.claims_down = True
    runner = _runner(store, sink, stop_after=2)
    task = asyncio.ensure_future(runner._router_worker("IB"))
    try:
        await _until(lambda: store.claims > 50)
    finally:
        await _stop(runner, task)
    assert sink.stuck == []


async def test_a_lane_making_progress_between_faults_pages_nothing(
    monkeypatch: pytest.MonkeyPatch, fast_worker: None
) -> None:
    """An UNORDERED lane keeps delivering other rows while one row keeps faulting. The log run
    spans those passes; the stuck streak does not, as the pooled streak resets on progress."""
    store, sink = _LaneStore(Stage.OUTBOUND.value, unordered=True), _Pages()
    runner = _runner(store, sink, stop_after=2)
    runner._ordering_default = OrderingMode.UNORDERED
    state = _poison_body(runner, "_process_delivery_item", monkeypatch)
    task = asyncio.ensure_future(runner._delivery_worker("OB"))
    try:
        await _until(lambda: state["faults"] > 30)
    finally:
        await _stop(runner, task)
    assert sink.stuck == []


async def test_a_batch_that_delivers_rows_before_its_fault_pages_nothing(
    monkeypatch: pytest.MonkeyPatch, fast_worker: None
) -> None:
    """Each claim resolves a good row and then faults on the poison row with it held: progress in
    the same pass, so no stuck streak, as the pooled path resets on ``made_progress``."""
    store, sink = _LaneStore(Stage.OUTBOUND.value, batch=True), _Pages()
    runner = _runner(store, sink, stop_after=2)
    runner._ordering_default = OrderingMode.UNORDERED
    state = _poison_body(runner, "_process_delivery_item", monkeypatch)
    task = asyncio.ensure_future(runner._delivery_worker("OB"))
    try:
        await _until(lambda: state["faults"] > 30)
    finally:
        await _stop(runner, task)
    assert sink.stuck == []


async def test_a_short_streak_pages_nothing(
    monkeypatch: pytest.MonkeyPatch, fast_worker: None
) -> None:
    """The horizon is wall clock, not a fault count: a streak far shorter than it pages nothing."""
    store, sink = _LaneStore(Stage.INGRESS.value), _Pages()
    runner = _runner(store, sink, stop_after=20)  # a horizon of minutes, even at 1 ms
    state = _poison_body(runner, "_process_ingress_item", monkeypatch)
    task = asyncio.ensure_future(runner._router_worker("IB"))
    try:
        await _until(lambda: state["faults"] > 50)
    finally:
        await _stop(runner, task)
    assert sink.stuck == []


async def test_a_sink_that_raises_does_not_kill_the_worker(
    monkeypatch: pytest.MonkeyPatch, fast_worker: None
) -> None:
    store, sink = _LaneStore(Stage.OUTBOUND.value), _Pages(raises=True)
    runner = _runner(store, sink, stop_after=2)
    state = _poison_body(runner, "_process_delivery_item", monkeypatch)
    task = asyncio.ensure_future(runner._delivery_worker("OB"))
    try:
        await _until(lambda: bool(sink.stuck))
        seen = state["faults"]
        await _until(lambda: state["faults"] > seen + 5)
        assert not task.done()
    finally:
        await _stop(runner, task)


def test_the_horizon_is_the_pooled_paths_wall_clock() -> None:
    # The pooled path waits 1 + 2 + 4 + 8 + 16 + 32 + 60 * 3 between its first and tenth fault.
    assert wiring_runner._stuck_horizon_seconds(10, 60.0) == pytest.approx(243.0)
    assert wiring_runner._stuck_horizon_seconds(2, 60.0) == pytest.approx(1.0)
    assert wiring_runner._stuck_horizon_seconds(1, 60.0) == 0.0  # it acts on the first fault


def test_the_horizon_is_cheap_for_any_count() -> None:
    started = time.perf_counter()
    assert wiring_runner._stuck_horizon_seconds(10**9, 60.0) == pytest.approx(
        63.0 + 60.0 * (10**9 - 1 - 6)
    )
    # A cap past the exponent clamp: the wait stops growing at 2**20 s, not at the cap.
    assert wiring_runner._stuck_horizon_seconds(10**9, float("inf")) == pytest.approx(
        (2**21 - 1) + 2**20 * (10**9 - 1 - 21)
    )
    assert time.perf_counter() - started < 0.5
