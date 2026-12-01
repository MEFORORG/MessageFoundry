# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""Vault BACKLOG #4770, findings A and B of engine PR 2574.

A: a hold a pause or a #122 halt ends leaves the head INFLIGHT, and a claim reads PENDING rows
only, so a worker re-armed without a restart would deliver a later row ahead of the stranded head.
The runner records what a per-lane worker left in flight, and every re-arm of that lane re-pends
the record before it claims (``RegistryRunner._repend_lane_stranded``).

B: the in-flight watch reads the store, so a full store outage left it unable to page anything.
It now pages ``lane_stuck`` through the alert sink, which needs no store, once a run of failed
reads reaches its bound.

Each test names the mutation it goes red under.
"""

from __future__ import annotations

import asyncio
import logging
from pathlib import Path
from typing import Any
from unittest.mock import ANY

import pytest

from messagefoundry.config.settings import EgressSettings
from messagefoundry.pipeline import stage_dispatcher, wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, Stage
from tests.test_backlog1611_inflight_watch import (
    RAW,
    RAW_B,
    _claimed_ingress_row,
    _fail_while,
    _fast_backoffs,
    _registry,
    _until,
    store,  # noqa: F401 -- the fixture
)


class _StuckSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stuck: list[tuple[str, str]] = []

    def lane_stuck(self, name: str, *, detail: str) -> None:
        self.stuck.append((name, detail))


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_pause_that_ends_a_delivery_hold_keeps_the_head_first_after_a_resume(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    claim_mode: str,
) -> None:
    """Finding A, the delivery worker's hold. The head's delivery faults and its re-pend keeps
    failing, so the lane is held; a pause ends the hold with the head INFLIGHT. The store heals, a
    later row is queued, and a start resumes the lane with no restart. The head is delivered
    before the later row, and nothing is left in flight. The per_lane case is red under: the
    per-lane re-pend of the record before the claim removed, which delivers the later row and
    strands the head. The pooled case drains through the dispatcher's own record (BACKLOG #5744)
    and is the same assertion in that claim mode, not a pin on the per-lane record."""
    _fast_backoffs(monkeypatch)
    # Long enough that only the pause ends the hold; short enough that the pooled head's T17
    # re-pend date, which this backoff sets, comes due inside the test.
    monkeypatch.setattr(stage_dispatcher, "_capped_backoff", lambda base, exp, cap: 1.0)
    monkeypatch.setattr(wiring_runner, "_capped_backoff", lambda base, exp, cap: 1.0)
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode=claim_mode,
        pooled_sweep_interval=0.05,
        egress=EgressSettings(deny_by_default=False),
    )
    real_item = runner._process_delivery_item
    delivered: list[str] = []
    faulting = True

    async def delivery(name: str, item: Any) -> Any:
        if faulting:
            raise RuntimeError("simulated store fault in the delivery handoff")
        delivered.append(item.message_id)
        return await real_item(name, item)

    monkeypatch.setattr(runner, "_process_delivery_item", delivery)
    calls: dict[str, int] = {}
    down = _fail_while(monkeypatch, store, "reschedule_claimed", calls)
    head = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "p")], now=1.0)
    await runner.start()
    try:
        runner.notify_work()

        async def holding() -> bool:
            return calls.get("reschedule_claimed", 0) >= 1

        await _until(holding)
        await runner.stop_outbound("OB")

        async def quiesced() -> bool:
            return runner.outbound_quiesced("OB")

        await _until(quiesced, timeout=3.0)
        assert await store.inflight_by_lane(stage=Stage.OUTBOUND.value) != {}
        down.clear()
        faulting = False
        later = await store.enqueue_message(
            channel_id="IB", raw=RAW_B, deliveries=[("OB", "p")], now=2.0
        )
        await runner.start_outbound("OB")
        runner.notify_work()

        async def both() -> bool:
            return len(delivered) >= 2

        await _until(both, timeout=8.0)
        assert delivered[:2] == [head, later]

        async def drained() -> bool:
            return await store.inflight_by_lane(stage=Stage.OUTBOUND.value) == {}

        await _until(drained)  # the wrapper records a row before its delivery resolves
    finally:
        await runner.stop()


@pytest.mark.parametrize("kind", ["router", "transform"])
async def test_a_failed_hand_back_at_the_halt_gate_is_re_pended_before_the_next_claim(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    """Finding A, the internal workers' halt gate. The hand-back after a claim fails and the
    fallback cannot write, so the worker returns with the row INFLIGHT. The record it leaves is
    re-pended before the respawned worker's first claim. Red under: ``_log_gate_after_claim``
    returning without the record."""
    _fast_backoffs(monkeypatch)
    runner = RegistryRunner(
        _registry(tmp_path), store, egress=EgressSettings(deny_by_default=False)
    )
    # The record holds ids only, so an ingress row stands in for either worker's claim.
    ids = [await _claimed_ingress_row(store)]
    assert await store.inflight_by_lane(stage=Stage.INGRESS.value) == {"IB": (1, ANY)}

    real = runner._repend_fence()

    class _Gated:
        """The claim's real lease, whose may_write the test closes while the gate holds."""

        writable = False

        def may_write(self) -> bool:
            return self.writable and real.may_write()

        def is_leader(self) -> bool:
            return real.is_leader()

        def superseded(self) -> bool:
            return real.superseded()

    async def no_release(*_a: Any, **_k: Any) -> bool:
        return False

    fence = _Gated()
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda _name: True)
    monkeypatch.setattr(runner, "_release_tail_on_stop", no_release)
    faults = wiring_runner._WorkerFaultLog(kind, "IB")
    gate = await runner._log_gate_after_claim(kind, "IB", list(ids), faults, fence)  # type: ignore[arg-type]
    assert gate is False
    assert runner._lane_stranded[(kind, "IB")].ids == tuple(ids)
    # The gate lifts, and this node leads under the lease the rows were claimed under.
    monkeypatch.setattr(runner, "_inbound_log_halted", lambda _name: False)
    fence.writable = True
    assert await runner._repend_lane_stranded(kind, "IB", faults) is True
    assert (kind, "IB") not in runner._lane_stranded
    assert await store.inflight_by_lane(stage=Stage.INGRESS.value) == {}
    assert await runner._repend_lane_stranded(kind, "IB", faults) is None


async def test_a_full_store_outage_pages_through_the_sink(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding B. Every read of the in-flight watch fails, as in a full store outage. Once the run
    of failed reads reaches its bound the watch pages ``lane_stuck`` through the sink, once per
    run, with a fixed detail; a read that succeeds ends the run, and the next outage pages again.
    Red under: the watch's failed tick only logging."""
    sink = _StuckSink()
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )

    async def outage(**_k: Any) -> Any:
        raise RuntimeError("simulated full store outage")

    real = store.inflight_by_lane
    monkeypatch.setattr(store, "inflight_by_lane", outage)
    bound = wiring_runner._INFLIGHT_WATCH_BLIND_PAGE_AFTER
    for _ in range(bound - 1):
        await runner._inflight_watch_tick()
    assert sink.stuck == []
    for _ in range(3):
        await runner._inflight_watch_tick()
    assert [name for name, _ in sink.stuck] == [wiring_runner._INFLIGHT_WATCH_SUBJECT]
    assert "RuntimeError" in sink.stuck[0][1] and "outage" not in sink.stuck[0][1]
    monkeypatch.setattr(store, "inflight_by_lane", real)
    await runner._inflight_watch_tick()
    monkeypatch.setattr(store, "inflight_by_lane", outage)
    for _ in range(bound):
        await runner._inflight_watch_tick()
    assert len(sink.stuck) == 2


async def test_a_hung_store_still_pages_through_the_sink(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Finding B: a store that hangs rather than raising. Both of the tick's store steps, the strand
    read and the held-lane checks, are bounded, so the run reaches its bound and pages. The bound
    is its own constant, not the interval. Red under: either step left unbounded (the tick hangs)."""
    monkeypatch.setattr(wiring_runner, "_INFLIGHT_WATCH_STEP_TIMEOUT_SECONDS", 0.05)
    sink = _StuckSink()
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )
    never = asyncio.Event()

    async def hang(*_a: Any, **_k: Any) -> Any:
        await never.wait()

    monkeypatch.setattr(store, "inflight_by_lane", hang)
    monkeypatch.setattr(runner, "_page_fault_held_lanes", hang)
    for _ in range(wiring_runner._INFLIGHT_WATCH_BLIND_PAGE_AFTER):
        await asyncio.wait_for(runner._inflight_watch_tick(), timeout=2.0)
    assert [name for name, _ in sink.stuck] == [wiring_runner._INFLIGHT_WATCH_SUBJECT]
    assert "TimeoutError" in sink.stuck[0][1]


async def test_a_raising_sink_does_not_end_the_watch(
    store: MessageStore,  # noqa: F811
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Finding B: the page is guarded, so a sink that raises is logged, the tick returns and still
    runs its held-lane step, and the page is tried again on the next failed tick, where it lands
    once and only once. Red under: the guard removed (the tick raises), or the page tried only at
    the bound (no second attempt)."""

    class _RaisingOnce(LoggingAlertSink):
        def __init__(self) -> None:
            self.attempts = 0
            self.landed = 0

        def lane_stuck(self, name: str, *, detail: str) -> None:
            self.attempts += 1
            if self.attempts == 1:
                raise RuntimeError("synthetic sink fault")
            self.landed += 1

    sink = _RaisingOnce()
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        alert_sink=sink,
        egress=EgressSettings(deny_by_default=False),
    )

    async def outage(**_k: Any) -> Any:
        raise RuntimeError("simulated full store outage")

    held_steps: list[int] = []

    async def page_step() -> None:
        held_steps.append(1)

    monkeypatch.setattr(store, "inflight_by_lane", outage)
    monkeypatch.setattr(runner, "_page_fault_held_lanes", page_step)
    bound = wiring_runner._INFLIGHT_WATCH_BLIND_PAGE_AFTER
    with caplog.at_level(logging.ERROR, logger="messagefoundry.pipeline.wiring_runner"):
        for _ in range(bound + 3):
            await runner._inflight_watch_tick()
    assert (sink.attempts, sink.landed) == (2, 1)
    assert len(held_steps) == bound + 3
    assert any("lane_stuck page failed" in r.getMessage() for r in caplog.records)
    await asyncio.sleep(0)
