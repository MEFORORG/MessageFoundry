# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #4770, engine PR 2574's findings A and B.

A. A hold that ends with claimed rows still in flight, by a pause or the #122 halt, followed by
a re-arm with no restart, let the lane's next claim take a later row past the stranded head:
every claim reads PENDING rows only. A deploying site would have seen later rows delivered or
routed ahead of the stranded head. The runner now records such rows (``_strand``), keyed by
worker and lane, and re-pends them before that lane's next claim (``_clear_stranded``),
whichever door re-armed it, modelled on the pooled dispatcher's ``_Stranded`` (BACKLOG #5744).
Its fencing follows that record: a record whose lease moved is dropped with a WARNING.

B. During a full store outage every read of the in-flight watch failed and was only logged, so
no strand could page. The watch now pages once per outage, through the alert sink, which needs
no store, once its reads have failed for the shortest age it pages a strand on.

Each test fails on the base and names its mutation.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from messagefoundry.config.models import BatchConfig, BuildupThreshold, StallThreshold
from messagefoundry.config.settings import EgressSettings
from messagefoundry.pipeline import wiring_runner
from messagefoundry.pipeline.alerts import LoggingAlertSink
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore, Stage
from tests.test_backlog1611_inflight_watch import (
    RAW,
    RAW_B,
    _EpochLease,
    _fail_while,
    _fast_backoffs,
    _inflight_at,
    _record_handoffs,
    _registry,
    _until,
)

RAW_C = "MSH|^~\\&|A|B|C|D|20260101||ADT^A01|MSG4770C|P|2.5.1\r"


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "b4770.db")
    yield s
    await s.close()


async def _outbound_inflight(store: MessageStore) -> int:
    held = await store.inflight_by_lane(stage=Stage.OUTBOUND.value)
    return held.get("OB", (0, 0.0))[0]


def _record_deliveries(
    monkeypatch: pytest.MonkeyPatch, runner: RegistryRunner, delivered: list[str], *, fault: bool
) -> None:
    """Record each delivered row's message id, in order. With ``fault`` the first delivery
    raises, as a store fault in the handoff does, so its row is the head the hold strands."""
    real = runner._process_delivery_item
    faulted = not fault

    async def recording(name: str, item: Any) -> Any:
        nonlocal faulted
        if not faulted:
            faulted = True
            raise RuntimeError("simulated store fault in the delivery handoff")
        out = await real(name, item)
        delivered.append(item.message_id)
        return out

    monkeypatch.setattr(runner, "_process_delivery_item", recording)


# --- A: the per_lane delivery hold a pause or the halt ends ---------------------------------


@pytest.mark.parametrize("door", ["pause-then-start", "halt-then-respawn"])
async def test_a_rearmed_delivery_lane_delivers_its_stranded_head_first(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, door: str
) -> None:
    """The head's delivery faults and its re-pend keeps failing, so the worker holds the lane. A
    pause, or the #122 halt, ends the hold with the head in flight. The store heals and the lane
    is re-armed with no restart: an operator start, or the respawn the halt's recovery makes. Red
    on the base, which delivers the later row and leaves the head in flight. Red under: the
    ``_clear_stranded`` call removed from ``_delivery_worker``."""
    _fast_backoffs(monkeypatch)
    # Every held retry waits 30 s, so only the pause or the halt can end the hold here.
    monkeypatch.setattr(wiring_runner, "_capped_backoff", lambda base, exp, cap: 30.0)
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        egress=EgressSettings(deny_by_default=False),
    )
    delivered: list[str] = []
    _record_deliveries(monkeypatch, runner, delivered, fault=True)
    calls: dict[str, int] = {}
    down = _fail_while(monkeypatch, store, "reschedule_claimed", calls)
    head = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "1")], now=1.0)
    later = await store.enqueue_message(
        channel_id="IB", raw=RAW_B, deliveries=[("OB", "2")], now=2.0
    )
    await runner.start()
    try:
        runner.notify_work()

        async def holding() -> bool:
            return calls.get("reschedule_claimed", 0) >= 1

        await _until(holding)
        if door == "pause-then-start":
            await runner.stop_outbound("OB")

            async def quiesced() -> bool:
                return runner.outbound_quiesced("OB")

            await _until(quiesced)
        else:
            runner._log_write_stopped = True  # the #122 halt latch

            async def returned() -> bool:
                return runner._workers["OB"].done()

            await _until(returned)
        assert await _outbound_inflight(store) == 1  # the head, stranded
        assert runner._stranded_rows  # recorded for the next claim
        down.clear()  # the store heals
        if door == "pause-then-start":
            await runner.start_outbound("OB")
        else:
            runner._log_write_stopped = False
            runner._spawn_worker("OB")

        async def both() -> bool:
            return len(delivered) >= 2

        await _until(both)
        assert delivered == [head, later]
        assert await _outbound_inflight(store) == 0
        assert not runner._stranded_rows
    finally:
        await runner.stop()


# --- A: a per_lane worker whose #122 hand-back did not land --------------------------------


@pytest.mark.parametrize("lease_after", ["same", "moved"])
async def test_a_respawned_router_routes_its_stranded_head_first(
    store: MessageStore,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    lease_after: str,
) -> None:
    """The #122 halt latches as the router worker's claim returns, and this node is not leading
    at the hand-back, so ``_log_gate_after_claim`` sends nothing and the worker returns with A in
    flight. Leadership comes back, the halt lifts and the restart door respawns the worker. Under
    the same lease the respawn re-pends A first, so A routes before B; red on the base, which
    routed B and left A in flight, and red under ``_clear_stranded`` removed from
    ``_router_worker``. Under a moved lease another node may hold A, so the record is dropped with
    a WARNING and B routes, as on the base (the fencing rule ``_Stranded`` follows)."""
    _fast_backoffs(monkeypatch)
    lease = _EpochLease()
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="per_lane",
        coordinator=lease,
        egress=EgressSettings(deny_by_default=False),
    )
    handed_off: list[str] = []
    _record_handoffs(monkeypatch, store, handed_off)
    real_claim = store.claim_next_fifo
    tripped = False

    async def claim(*a: Any, **k: Any) -> Any:
        nonlocal tripped
        item = await real_claim(*a, **k)
        if item is not None and k.get("stage") == Stage.INGRESS.value and not tripped:
            tripped = True
            runner._log_halted.add("IB")  # the halt latches as the claim returns
            lease.held = False  # and this node is not leading at the hand-back
        return item

    monkeypatch.setattr(store, "claim_next_fifo", claim)
    await runner.start()
    try:
        a = await store.enqueue_ingress(channel_id="IB", raw=RAW)
        runner.notify_work()

        async def returned() -> bool:
            return runner._router_workers["IB"].done()

        await _until(returned)
        assert await _inflight_at(store, Stage.INGRESS) == 1
        b = await store.enqueue_ingress(channel_id="IB", raw=RAW_B)
        lease.held = True
        if lease_after == "moved":
            lease.epoch = 8  # another node led in between
        runner._lift_log_halt("IB")
        with caplog.at_level(logging.WARNING, logger="messagefoundry.pipeline.wiring_runner"):
            runner._ensure_inbound_workers("IB")

            async def b_routed() -> bool:
                return b in handed_off

            await _until(b_routed)
            if lease_after == "same":

                async def a_routed() -> bool:
                    return a in handed_off

                await _until(a_routed)
                assert handed_off == [a, b]
                assert await _inflight_at(store, Stage.INGRESS) == 0
            else:
                assert handed_off == [b]
                assert await _inflight_at(store, Stage.INGRESS) == 1
                assert any("another node may have led" in r.getMessage() for r in caplog.records)
        assert not runner._stranded_rows
    finally:
        await runner.stop()


# --- A: the pooled batch guard's coalesced extras -------------------------------------------


async def test_a_pooled_batch_lane_delivers_its_stranded_extras_before_a_later_row(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pooled claim mode. A batching lane claims head H and coalesces E, then its body faults and
    the extras guard's re-pend keeps failing until a pause ends it, leaving E in flight. The
    dispatcher's own record (#5744) re-pends H on the resume, and H's delivery path re-pends E
    before anything else, so E goes out before L. Red on the base, which delivered H then L and
    left E in flight. Red under: the ``_clear_stranded`` arm removed from ``_dispatch_delivery``."""
    _fast_backoffs(monkeypatch)
    # Only the runner's extras guard waits 30 s; the dispatcher's own head hold stays fast.
    monkeypatch.setattr(wiring_runner, "_capped_backoff", lambda base, exp, cap: 30.0)
    runner = RegistryRunner(
        _registry(tmp_path),
        store,
        claim_mode="pooled",
        pooled_sweep_interval=0.05,
        egress=EgressSettings(deny_by_default=False),
    )
    delivered: list[str] = []
    _record_deliveries(monkeypatch, runner, delivered, fault=False)
    calls: dict[str, int] = {}
    down = _fail_while(monkeypatch, store, "reschedule_claimed", calls)
    real_claim = store.claim_next_fifo

    async def coalesce_then_fault(name: str, cfg: Any, members: list[Any]) -> Any:
        extra = await real_claim(name)
        assert extra is not None
        members.append(extra)
        raise RuntimeError("simulated store fault in the batch body")

    monkeypatch.setattr(runner, "_deliver_coalesced_batch", coalesce_then_fault)
    await runner.start()
    try:
        # Paused while the rows go in, so the first claim sees all three and the batch config.
        await runner.stop_outbound("OB")
        runner._batch["OB"] = BatchConfig(max_count=2, max_wait_ms=50)
        h = await store.enqueue_message(channel_id="IB", raw=RAW, deliveries=[("OB", "1")], now=1.0)
        e = await store.enqueue_message(
            channel_id="IB", raw=RAW_B, deliveries=[("OB", "2")], now=2.0
        )
        later = await store.enqueue_message(
            channel_id="IB", raw=RAW_C, deliveries=[("OB", "3")], now=3.0
        )
        await runner.start_outbound("OB")

        async def holding() -> bool:
            return calls.get("reschedule_claimed", 0) >= 1

        await _until(holding)
        await runner.stop_outbound("OB")

        async def quiesced() -> bool:
            return runner.outbound_quiesced("OB")

        await _until(quiesced)
        assert await _outbound_inflight(store) == 2  # H and E
        down.clear()
        runner._batch.pop("OB")  # the recovery delivers row by row
        await runner.start_outbound("OB")

        async def all_three() -> bool:
            return len(delivered) >= 3

        await _until(all_three)
        assert delivered == [h, e, later]
        assert await _outbound_inflight(store) == 0
        assert not runner._stranded_rows
    finally:
        await runner.stop()


# --- B: the watch pages a full store outage --------------------------------------------------


class _StuckSink(LoggingAlertSink):
    def __init__(self) -> None:
        self.stuck: list[tuple[str, str]] = []

    def lane_stuck(self, name: str, *, detail: str) -> None:
        self.stuck.append((name, detail))


def _watch_runner(
    store: MessageStore, tmp_path: Path, sink: _StuckSink, age: float | None
) -> RegistryRunner:
    return RegistryRunner(
        _registry(tmp_path),
        store,
        alert_sink=sink,
        buildup_default=BuildupThreshold(max_oldest_seconds=age),
        stall_default=StallThreshold(max_oldest_seconds=None),
        egress=EgressSettings(deny_by_default=False),
    )


async def test_a_full_store_outage_pages_through_the_in_flight_watch_once_per_outage(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every read of the watch fails. It pages ``lane_stuck`` under ``store:inflight-watch`` once
    the outage outlasts the shortest age it pages on, once per outage, and again after a read
    succeeds and the store goes down again. Red on the base, which only logged each failure. Red
    under: ``_note_watch_blind`` not called, or its latch not reset by a read that succeeds."""
    _fast_backoffs(monkeypatch)
    sink = _StuckSink()
    runner = _watch_runner(store, tmp_path, sink, age=0.1)
    calls: dict[str, int] = {}
    down = _fail_while(monkeypatch, store, "inflight_by_lane", calls)
    await runner.start()
    try:

        async def paged(n: int) -> bool:
            return len(sink.stuck) >= n

        await _until(lambda: paged(1))
        reads = calls["inflight_by_lane"]

        async def read_since(start: int, n: int) -> bool:
            return calls["inflight_by_lane"] >= start + n

        await _until(lambda: read_since(reads, 4))  # several more failed ticks
        assert [name for name, _ in sink.stuck] == ["store:inflight-watch"]
        assert "has failed every check" in sink.stuck[0][1]
        down.clear()
        healed = calls["inflight_by_lane"]
        await _until(lambda: read_since(healed, 2))  # reads that succeed end the outage
        down.set()
        await _until(lambda: paged(2))
        assert [name for name, _ in sink.stuck] == ["store:inflight-watch"] * 2
    finally:
        await runner.stop()


async def test_a_watch_with_every_age_off_does_not_page_an_outage(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The control: with every age off the watch reads nothing, so an outage costs it nothing to
    see and nothing pages."""
    _fast_backoffs(monkeypatch)
    sink = _StuckSink()
    runner = _watch_runner(store, tmp_path, sink, age=None)
    calls: dict[str, int] = {}
    _fail_while(monkeypatch, store, "inflight_by_lane", calls)
    await runner.start()
    try:
        await asyncio.sleep(0.4)
        assert calls.get("inflight_by_lane", 0) == 0
        assert sink.stuck == []
    finally:
        await runner.stop()


async def test_a_fault_in_the_outage_check_does_not_end_the_watch(
    store: MessageStore, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The outage check reads what the strand check reads, so the fault that failed the tick can
    fail it too. The watch must outlive that, as it outlives a failed tick. Red under: the outage
    check called unguarded in the watch loop's except arm, which ends the watch task."""
    _fast_backoffs(monkeypatch)
    sink = _StuckSink()
    runner = _watch_runner(store, tmp_path, sink, age=0.1)
    ticks = 0

    def broken() -> Any:
        nonlocal ticks
        ticks += 1
        raise RuntimeError("simulated fault in the watch's own reads")

    monkeypatch.setattr(runner, "_inflight_watch_ages", broken)
    await runner.start()
    try:

        async def several() -> bool:
            return ticks >= 6  # three ticks, each failing in both reads

        await _until(several)
        assert runner._inflight_watch is not None and not runner._inflight_watch.done()
    finally:
        await runner.stop()
