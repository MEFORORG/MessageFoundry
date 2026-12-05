# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""A per-lane worker whose handoff faults on every pass pages ``lane_stuck`` (BACKLOG #6785).

A per-lane worker (every worker under ``claim_mode = per_lane``, and the delivery worker of a pooled
UNORDERED outbound) survives an unexpected fault by handing its claimed rows back and retrying
(BACKLOG #1611). The re-pend undoes the claim's ``attempts`` increment, so ``max_attempts`` never
bounds a row whose handoff faults every pass, and the worker's log lines back off (BACKLOG #1844).
The pooled dispatcher bounds the same shape with its ADR 0070 infra-fault streak, which pages
``lane_stuck`` (or STOPs the lane); the per-lane workers had no such signal, so a lane could retry
forever with nothing paged. These tests pin the page: once per fault run, at the runner's
``infra_fault_stop_after``, and not before.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import Registry
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import Stage
from messagefoundry.store.store import OutboxItem

RAW = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG6785|P|2.5.1\r"

_BOUND = 3


class _RecordingSink(LoggingAlertSink):
    def __init__(self) -> None:
        super().__init__()
        self.stuck: list[tuple[str, str]] = []

    def lane_stuck(self, name: str, *, detail: str) -> None:
        self.stuck.append((name, detail))


class _EveryPassStore:
    """Hands the same claimed row out on every claim, so a per-item body that raises makes the
    worker fault on every pass. Records every ``reschedule_claimed``."""

    def __init__(self, stage: str) -> None:
        self.item = OutboxItem(
            id="row-1",
            message_id="msg-1",
            channel_id="IB",
            destination_name="OB",
            payload=RAW,
            attempts=1,
            stage=stage,
        )
        self.rescheduled = 0

    async def claim_next_fifo(self, *a: Any, **k: Any) -> OutboxItem | None:
        return self.item

    async def claim_ready(self, **k: Any) -> list[OutboxItem]:
        return [self.item]

    async def reschedule_claimed(
        self, ids: Any, next_attempt_at: float, now: float | None = None
    ) -> None:
        self.rescheduled += 1


async def _until(predicate: Any, timeout: float = 5.0) -> None:
    elapsed = 0.0
    while not predicate():
        await asyncio.sleep(0.01)
        elapsed += 0.01
        if elapsed > timeout:
            raise AssertionError("condition not met within timeout")


_WORKERS = [
    ("_router_worker", "_process_ingress_item", Stage.INGRESS.value),
    ("_transform_worker", "_process_routed_batch", Stage.ROUTED.value),
    ("_response_worker", "_process_response_item", Stage.RESPONSE.value),
    ("_delivery_worker", "_process_delivery_item", Stage.OUTBOUND.value),
]


async def _drive(
    worker_attr: str,
    body_attr: str,
    stage: str,
    monkeypatch: pytest.MonkeyPatch,
    *,
    faults_wanted: int,
) -> tuple[_RecordingSink, int]:
    """Run one per-lane worker until its body has raised ``faults_wanted`` times, then stop it.
    Returns the sink and how many times the body raised."""
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.005)
    store = _EveryPassStore(stage)
    sink = _RecordingSink()
    runner = RegistryRunner(
        Registry(),
        store,  # type: ignore[arg-type]
        poll_interval=0.02,
        claim_mode="per_lane",
        infra_fault_stop_after=_BOUND,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    runner._running = True
    raised = {"n": 0}

    async def raiser(*a: Any, **k: Any) -> Any:
        raised["n"] += 1
        raise RuntimeError("simulated fault after the claim committed")

    monkeypatch.setattr(runner, body_attr, raiser)
    task = asyncio.ensure_future(getattr(runner, worker_attr)("IB"))
    try:
        await _until(lambda: raised["n"] >= faults_wanted and store.rescheduled >= faults_wanted)
    finally:
        runner._stop.set()
        for ev in (runner._work, runner._ingress_work, runner._routed_work, runner._response_work):
            ev.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return sink, raised["n"]


@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _WORKERS)
async def test_a_lane_faulting_every_pass_pages_lane_stuck_once(
    worker_attr: str, body_attr: str, stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    sink, raised = await _drive(
        worker_attr, body_attr, stage, monkeypatch, faults_wanted=3 * _BOUND
    )
    assert raised >= 3 * _BOUND  # the fault really kept firing past the bound
    assert len(sink.stuck) == 1, sink.stuck  # paged, and once per run rather than per fault
    name, detail = sink.stuck[0]
    assert name == "IB"
    assert worker_attr.split("_")[1] in detail  # names the worker, e.g. "delivery worker"
    assert "claim_mode per_lane" in detail


def test_fewer_faults_than_the_bound_page_nothing() -> None:
    # The control: the page above is the bound's, not something every fault sends.
    pages: list[int] = []
    faults = wiring_runner._WorkerFaultLog(
        "delivery", "OB", stuck_after=_BOUND, on_stuck=pages.append
    )
    exc = RuntimeError("synthetic")
    for _ in range(_BOUND - 1):
        faults.failed(exc, "delivery worker %r: unexpected error")
        faults.repend_failed(exc, "%s worker %r: re-pend failed", "delivery", "OB")
    assert pages == []
    faults.failed(exc, "delivery worker %r: unexpected error")
    assert pages == [_BOUND]


def test_the_page_rearms_when_the_fault_run_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that closes on quiet re-arms the page, so a lane that gets stuck again pages again."""
    monkeypatch.setattr(wiring_runner, "_FAULT_RUN_QUIET_SECONDS", 0.0)
    pages: list[int] = []
    faults = wiring_runner._WorkerFaultLog("delivery", "OB", stuck_after=2, on_stuck=pages.append)
    exc = RuntimeError("synthetic")
    for _ in range(4):
        faults.failed(exc, "delivery worker %r: unexpected error")
    assert pages == [2]
    faults.healthy()  # quiet already passed (0 s), so the run closes
    for _ in range(2):
        faults.failed(exc, "delivery worker %r: unexpected error")
    assert pages == [2, 2]


def test_a_page_that_raises_does_not_escape_the_fault_arm() -> None:
    def boom(count: int) -> None:
        raise RuntimeError("sink down")

    faults = wiring_runner._WorkerFaultLog("delivery", "OB", stuck_after=1, on_stuck=boom)
    faults.failed(RuntimeError("synthetic"), "delivery worker %r: unexpected error")
