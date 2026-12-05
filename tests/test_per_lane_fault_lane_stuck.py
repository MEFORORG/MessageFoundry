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
import logging
from typing import Any

import pytest

from messagefoundry.config.models import OrderingMode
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


def _row(n: int, stage: str) -> OutboxItem:
    return OutboxItem(
        id=f"row-{n}",
        message_id=f"msg-{n}",
        channel_id="IB",
        destination_name="OB",
        payload=RAW,
        attempts=1,
        stage=stage,
    )


class _EveryPassStore:
    """Hands the same claimed row out on every claim, so a per-item body that raises makes the
    worker fault on every pass. Records every ``reschedule_claimed``."""

    def __init__(self, stage: str) -> None:
        self.item = _row(1, stage)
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
    store = _EveryPassStore(stage)
    raised = {"n": 0}

    async def raiser(*a: Any, **k: Any) -> Any:
        raised["n"] += 1
        raise RuntimeError("simulated fault after the claim committed")

    sink = await _run_worker(
        worker_attr,
        store,
        monkeypatch,
        {body_attr: raiser},
        lambda: raised["n"] >= faults_wanted and store.rescheduled >= faults_wanted,
    )
    return sink, raised["n"]


async def _run_worker(
    worker_attr: str,
    store: _EveryPassStore,
    monkeypatch: pytest.MonkeyPatch,
    patches: dict[str, Any],
    done: Any,
    *,
    batch: bool = False,
) -> _RecordingSink:
    """Run one per-lane worker on ``store``, with ``patches`` replacing runner methods, until
    ``done()`` holds, then stop it. Returns the alert sink. ``batch`` makes each worker claim
    two rows a pass: a FIFO batch of two, and an UNORDERED delivery lane."""
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.005)
    sink = _RecordingSink()
    runner = RegistryRunner(
        Registry(),
        store,  # type: ignore[arg-type]
        poll_interval=0.02,
        claim_mode="per_lane",
        infra_fault_stop_after=_BOUND,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
        fifo_claim_batch=2 if batch else 1,
    )
    runner._running = True
    if batch:
        runner._ordering["IB"] = OrderingMode.UNORDERED
    for attr, fn in patches.items():
        monkeypatch.setattr(runner, attr, fn)
    task = asyncio.ensure_future(getattr(runner, worker_attr)("IB"))
    try:
        await _until(done)
    finally:
        runner._stop.set()
        for ev in (runner._work, runner._ingress_work, runner._routed_work, runner._response_work):
            ev.set()
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
    return sink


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


_EXC = RuntimeError("synthetic")
_MSG = "delivery worker %r: unexpected error"


def _log(pages: list[int], *, after: int = _BOUND, horizon: float = 0.0) -> Any:
    return wiring_runner._WorkerFaultLog(
        "delivery", "OB", stuck_after=after, stuck_horizon=horizon, on_stuck=pages.append
    )


def test_fewer_faults_than_the_bound_page_nothing() -> None:
    # The control: the page above is the bound's, not something every fault sends.
    pages: list[int] = []
    faults = _log(pages)
    for _ in range(_BOUND - 1):
        faults.failed(_EXC, _MSG)
    assert pages == []
    faults.failed(_EXC, _MSG)
    assert pages == [_BOUND]


def test_failed_repends_alone_page() -> None:
    # A lane held by a re-pend that keeps failing is stuck too, with one fault-arm entry.
    pages: list[int] = []
    faults = _log(pages)
    faults.failed(_EXC, _MSG)
    for _ in range(_BOUND - 1):
        faults.repend_failed(_EXC, "%s worker %r: re-pend failed", "delivery", "OB")
    assert pages == [_BOUND]


def test_a_pass_that_makes_progress_resets_the_streak() -> None:
    """Faults retried successfully between good passes are not a stuck lane: the streak is
    consecutive faults with no progress, as the pooled ADR 0070 streak is."""
    pages: list[int] = []
    faults = _log(pages)
    for _ in range(5):
        for _ in range(_BOUND - 1):
            faults.failed(_EXC, _MSG)
        faults.healthy(progressed=True)
    assert pages == []


def test_an_empty_claim_does_not_reset_the_streak() -> None:
    # The except arm dates the held row ahead, so the next claim can come back empty for that
    # reason alone; that is no evidence the fault has gone.
    pages: list[int] = []
    faults = _log(pages)
    for _ in range(_BOUND):
        faults.failed(_EXC, _MSG)
        faults.healthy()
    assert pages == [_BOUND]


def test_the_page_waits_for_the_horizon() -> None:
    # The count alone is not the gate: per-lane retries every second, so the streak must also
    # have lasted the horizon.
    pages: list[int] = []
    faults = _log(pages, horizon=3600.0)
    for _ in range(4 * _BOUND):
        faults.failed(_EXC, _MSG)
    assert pages == []


def test_the_page_rearms_after_progress() -> None:
    pages: list[int] = []
    faults = _log(pages, after=2)
    for _ in range(4):
        faults.failed(_EXC, _MSG)
    assert pages == [2]
    faults.healthy(progressed=True)
    for _ in range(2):
        faults.failed(_EXC, _MSG)
    assert pages == [2, 2]


def test_the_page_rearms_when_the_fault_run_closes(monkeypatch: pytest.MonkeyPatch) -> None:
    """A run that closes on quiet re-arms the page too, so a lane stuck again pages again."""
    monkeypatch.setattr(wiring_runner, "_FAULT_RUN_QUIET_SECONDS", 0.0)
    pages: list[int] = []
    faults = _log(pages, after=2)
    for _ in range(4):
        faults.failed(_EXC, _MSG)
    assert pages == [2]
    faults.healthy()  # quiet already passed (0 s), so the run closes
    for _ in range(2):
        faults.failed(_EXC, _MSG)
    assert pages == [2, 2]


def _flaky_sink_log(calls: list[int], *, fails: int) -> Any:
    """A fault log paging at the first fault through a sink that records each call and raises
    on the first ``fails`` of them, with a message that differs on every call."""

    def flaky(count: int) -> None:
        calls.append(count)
        if len(calls) <= fails:
            raise RuntimeError(f"sink down, request {len(calls)}")

    return wiring_runner._WorkerFaultLog(
        "delivery", "OB", stuck_after=1, stuck_horizon=0.0, on_stuck=flaky
    )


def _alert_failure_lines(caplog: pytest.LogCaptureFixture) -> list[logging.LogRecord]:
    return [r for r in caplog.records if "lane_stuck alert failed" in r.getMessage()]


def test_a_page_that_raises_is_tried_again_with_its_line_on_a_backoff(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A sink that stays down is tried at every fault, so a transient failure cannot lose the
    page, but its traceback is logged only on the 1st, 2nd, 4th and 8th failure, although its
    error text differs every time."""
    calls: list[int] = []
    faults = _flaky_sink_log(calls, fails=100)
    with caplog.at_level("WARNING", logger=wiring_runner.log.name):
        for _ in range(10):
            faults.failed(_EXC, _MSG)  # the page raises; it must not escape the fault arm
    assert len(calls) == 10
    assert len(_alert_failure_lines(caplog)) == 4


def test_a_page_that_raised_once_lands_at_the_next_fault(
    caplog: pytest.LogCaptureFixture,
) -> None:
    calls: list[int] = []
    faults = _flaky_sink_log(calls, fails=1)
    with caplog.at_level("WARNING", logger=wiring_runner.log.name):
        for _ in range(5):
            faults.failed(_EXC, _MSG)
    assert calls == [1, 2]  # retried once, then paged, and not again in this streak
    assert len(_alert_failure_lines(caplog)) == 1
    assert any("lane_stuck alert sent after 1" in r.getMessage() for r in caplog.records)


def test_each_streak_logs_its_own_first_failed_page(caplog: pytest.LogCaptureFixture) -> None:
    """The failed-page count is per streak, so a later stuck episode's first failed page is
    logged rather than falling between an earlier episode's emissions."""
    calls: list[int] = []
    faults = _flaky_sink_log(calls, fails=100)
    with caplog.at_level("WARNING", logger=wiring_runner.log.name):
        for _ in range(2):
            faults.failed(_EXC, _MSG)
        faults.healthy(progressed=True)  # the streak ends with its page unsent
        faults.failed(_EXC, _MSG)
    assert len(calls) == 3
    assert len(_alert_failure_lines(caplog)) == 3  # 1st and 2nd of one streak, 1st of the next


# --- a pass that resolved a row before its fault made progress ---------------------------------


class _TwoRowStore(_EveryPassStore):
    """Hands out the same two rows on every batch claim: ``row-1`` then ``row-2``."""

    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.second = _row(2, stage)

    async def claim_next_fifo_batch(self, *a: Any, **k: Any) -> list[OutboxItem]:
        return [self.item, self.second]

    async def claim_ready(self, **k: Any) -> list[OutboxItem]:
        return [self.item, self.second]


async def _drive_progressing(
    worker_attr: str,
    stage: str,
    monkeypatch: pytest.MonkeyPatch,
    patches: dict[str, Any],
    raised: dict[str, int],
) -> _RecordingSink:
    """Run one per-lane worker whose every pass resolves a row and then raises, until it has
    raised ``3 * _BOUND`` times; ``patches`` replace runner methods to make it so. Waits on the
    raise count, not the re-pend count: a fault after the pass cleared its rows re-pends nothing.
    """
    return await _run_worker(
        worker_attr,
        _TwoRowStore(stage),
        monkeypatch,
        patches,
        lambda: raised["n"] > 3 * _BOUND,
        batch=True,
    )


_MID_BATCH = [
    ("_router_worker", "_process_ingress_item", Stage.INGRESS.value),
    ("_transform_worker", "_process_routed_item", Stage.ROUTED.value),
    ("_delivery_worker", "_process_delivery_item", Stage.OUTBOUND.value),
]


@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _MID_BATCH)
async def test_a_fault_after_a_resolved_row_does_not_page(
    worker_attr: str, body_attr: str, stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pass whose fault follows a resolved row ends the streak, as the pooled ADR 0070 streak
    resets on a fault with progress before it (the Lander's hold on PR 3647, item 1). The store
    hands both rows out on every pass, so every pass has that shape; what a real store claims
    next is not modelled here. For the delivery worker this is an UNORDERED lane, where it also
    means a row that faults every pass while others deliver is not paged: that consequence is an
    open review finding awaiting a ruling, and this case pins the hold's rule, not a verdict on
    it."""
    raised = {"n": 0}

    async def first_resolves(lane: str, item: OutboxItem, *a: Any, **k: Any) -> Any:
        if item.id == "row-1":
            return wiring_runner._ItemOutcome.PROCESSED, None
        raised["n"] += 1
        raise RuntimeError("simulated fault on the second row")

    sink = await _drive_progressing(
        worker_attr, stage, monkeypatch, {body_attr: first_resolves}, raised
    )
    assert sink.stuck == []


@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _MID_BATCH)
async def test_the_batch_harness_pages_when_no_row_resolves(
    worker_attr: str, body_attr: str, stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control for the test above, in the same two-row harness: when the first row faults
    too, no pass made progress, and the lane pages once."""
    raised = {"n": 0}

    async def every_row_faults(*a: Any, **k: Any) -> Any:
        raised["n"] += 1
        raise RuntimeError("simulated fault on the first row")

    sink = await _drive_progressing(
        worker_attr, stage, monkeypatch, {body_attr: every_row_faults}, raised
    )
    assert len(sink.stuck) == 1, sink.stuck


@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _MID_BATCH[:2])
async def test_an_overtaken_repend_after_a_resolved_row_ends_the_streak(
    worker_attr: str, body_attr: str, stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Passes alternate: one faults on its first row with no progress, the next resolves its
    first row and then hands the second back with an overtaken re-pend, which is no fault. The
    second shape made progress, so the first shape's faults never build a streak to page on."""
    raised = {"n": 0}
    passes = {"n": 0}

    async def alternating(lane: str, item: OutboxItem, *a: Any, **k: Any) -> Any:
        if item.id == "row-1":
            passes["n"] += 1
            if passes["n"] % 2:
                raised["n"] += 1
                raise RuntimeError("simulated fault with no progress")
            return wiring_runner._ItemOutcome.PROCESSED, None
        raise wiring_runner.SandboxRefusalOvertaken("overtaken by a reload")

    sink = await _drive_progressing(
        worker_attr, stage, monkeypatch, {body_attr: alternating}, raised
    )
    assert sink.stuck == []


# The delivery worker runs no build-up check.
@pytest.mark.parametrize(("worker_attr", "body_attr", "stage"), _MID_BATCH[:2])
async def test_a_fault_after_the_whole_pass_resolved_does_not_page(
    worker_attr: str, body_attr: str, stage: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The build-up check runs after the pass handed every row off; its fault is no evidence the
    lane is stuck."""
    monkeypatch.setattr(wiring_runner, "_BUILDUP_CHECK_INTERVAL", 0.0)
    raised = {"n": 0}

    async def resolves(*a: Any, **k: Any) -> Any:
        return wiring_runner._ItemOutcome.PROCESSED, None

    async def buildup_raises(*a: Any, **k: Any) -> None:
        raised["n"] += 1
        raise RuntimeError("simulated build-up read fault")

    sink = await _drive_progressing(
        worker_attr,
        stage,
        monkeypatch,
        {body_attr: resolves, "_maybe_alert_buildup": buildup_raises},
        raised,
    )
    assert sink.stuck == []


def test_a_fault_with_progress_ends_the_streak() -> None:
    pages: list[int] = []
    faults = _log(pages)
    for _ in range(5):
        for _ in range(_BOUND - 1):
            faults.failed(_EXC, _MSG)
        faults.failed(_EXC, _MSG, progressed=True)
    assert pages == []
    for _ in range(_BOUND):  # the control: faults with no progress after it still page
        faults.failed(_EXC, _MSG)
    assert pages == [_BOUND]


def test_the_runner_horizon_matches_the_pooled_backoff() -> None:
    runner = RegistryRunner(
        Registry(),
        _EveryPassStore(Stage.OUTBOUND.value),  # type: ignore[arg-type]
        claim_mode="per_lane",
        infra_fault_stop_after=10,
        infra_fault_backoff_cap=60.0,
        egress=EgressSettings(deny_by_default=False),
    )
    faults = runner._worker_fault_log("delivery", "OB")
    # The pooled lane's capped backoff between its 1st and 10th fault: 1+2+4+8+16+32+60+60+60.
    assert faults._stuck_horizon == pytest.approx(243.0)


def test_a_pooled_unordered_delivery_worker_names_its_claim_mode(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(wiring_runner, "_WORKER_ERROR_BACKOFF_SECONDS", 0.0)
    sink = _RecordingSink()
    runner = RegistryRunner(
        Registry(),
        _EveryPassStore(Stage.OUTBOUND.value),  # type: ignore[arg-type]
        claim_mode="pooled",
        infra_fault_stop_after=_BOUND,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    faults = runner._worker_fault_log("delivery", "OB")
    for _ in range(_BOUND):
        faults.failed(_EXC, _MSG)
    assert [name for name, _ in sink.stuck] == ["OB"]
    assert "claim_mode pooled" in sink.stuck[0][1]


def test_the_logging_sink_does_not_claim_retry_forever(caplog: pytest.LogCaptureFixture) -> None:
    # The per-lane page fires under the default infra_fault_policy = stop too.
    with caplog.at_level("WARNING"):
        LoggingAlertSink().lane_stuck("IB", detail="router worker (claim_mode per_lane)")
    assert "lane_stuck" in caplog.text
    assert "retry_forever" not in caplog.text
