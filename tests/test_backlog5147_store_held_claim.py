# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 MessageFoundry Foundation, LLC and contributors
"""BACKLOG #5147: a lane the store keeps connector-less charges no attempt, whichever door armed it.

When the store stops an outbound's CA check, the lane has no connector and nothing is known
against its CA. Before this item only the operator control route held such a lane (vault BACKLOG
#3746). Every other door resumed it: a schedule tick, a calendar resume, an alert rule's restart,
a plain start, and the boot itself, which never paused a lane that failed there. The resumed lane
claimed its rows with no connector and charged each an attempt, so under ``max_attempts`` 1 a
deploying site would have seen them dead-lettered for a fault in its own store. And the rule path
could undo the operator's hold, since the failure raises the ``connection_stopped`` alert a rule
may answer with a restart.

The hold is now read at both ends. Every start checks the CA again and, while the store still
stops it, parks the lane as the engine's (``_start_outbound_unsafe``). The claim holds a lane no
start reached: a claimed row on such a lane goes back unsent, with no attempt spent, and the lane
is parked (``_hold_store_held_rows``), in both claim modes and on the batch body. A start once the
store is back resumes it.

Each test names the mutation it goes red under. These replace the tests in
``tests/test_dialling_ca_followups.py`` that pinned the old one-door hold as main's behaviour.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

import messagefoundry.auth.trust_anchors as ta
from messagefoundry.api.app import _alert_control_action
from messagefoundry.config.models import BatchConfig, OrderingMode, RetryPolicy
from messagefoundry.config.settings import EgressSettings
from messagefoundry.config.wiring import MLLP, Registry, build_outbound_connection
from messagefoundry.pipeline import Engine
from messagefoundry.pipeline.wiring_runner import RegistryRunner
from messagefoundry.store import MessageStore
from tests.test_connection_scheduler import _wait_until
from tests.test_dialling_ca_followups import _ADT, _control, _store_stopped_runner
from tests.test_dr_outlive_deadline import _rows
from tests.test_dr_passive_followups import _runner
from tests.test_outbound_ca_anchors import _at, _ca, _day_schedule, _outbound_registry, _sha
from tests.test_trust_anchors import _FaultyAuditStore, _path_ok

#: One attempt, so a charged claim dead-letters the row and shows at once.
_ONE = RetryPolicy(max_attempts=1)


@pytest.fixture
def judged(monkeypatch: pytest.MonkeyPatch) -> None:
    """The ACL and path read as owner-only, so only the store fault stops the check."""
    monkeypatch.setattr(ta, "dacl_is_owner_only", lambda _p: True)
    monkeypatch.setattr(ta, "anchor_path_verdict", _path_ok)


@pytest.fixture
async def store(tmp_path: Path) -> AsyncIterator[MessageStore]:
    s = await MessageStore.open(tmp_path / "b5147.db")
    yield s
    await s.close()


async def _queue(store: MessageStore) -> str:
    return await store.enqueue_message(channel_id="IB_X", raw=_ADT, deliveries=[("OUT", _ADT)])


async def _row(store: MessageStore, row_id: str) -> tuple[str, int]:
    (row,) = await store.outbox_for(row_id)
    return row["status"], row["attempts"]


def _held(runner: RegistryRunner) -> bool:
    """The lane is down as the engine's park, with no connector, on the store-fault line."""
    return (
        not runner.outbound_running("OUT")
        and "OUT" in runner._gate_parked
        and runner._store_held("OUT")
    )


# --- the claim: a lane no start reached ------------------------------------------------------


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
@pytest.mark.parametrize("ordering", [OrderingMode.FIFO, OrderingMode.UNORDERED])
async def test_a_lane_that_failed_at_boot_on_the_store_fault_charges_its_claim_nothing(
    store: MessageStore,
    tmp_path: Path,
    judged: None,
    claim_mode: str,
    ordering: OrderingMode,
) -> None:
    """The boot records the failure and spawns the worker unpaused, so the row was claimed with no
    connector and, at ``max_attempts`` 1, dead-lettered. Red under: the claim-side
    ``_store_held`` arm removed from ``_process_delivery_item``, which reads ('dead', 1)."""
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"retry": _ONE, "ordering": ordering},
        claim_mode=claim_mode,
    )
    await runner.start()
    try:
        assert runner._store_held("OUT") and runner.outbound_running("OUT")
        row_id = await _queue(store)
        await _wait_until(lambda: _held(runner))
        await asyncio.sleep(0.3)  # long enough for a resumed lane to claim again
        assert await _row(store, row_id) == ("pending", 0)
        assert _held(runner)
    finally:
        await runner.stop()


@pytest.mark.parametrize("claim_mode", ["per_lane", "pooled"])
async def test_a_batching_lane_the_store_keeps_down_charges_its_batch_nothing(
    store: MessageStore, tmp_path: Path, judged: None, claim_mode: str
) -> None:
    """The batch twin. Red under: the ``_store_held`` arm removed from
    ``_deliver_coalesced_batch``, whose ``mark_batch_failed`` dead-letters every member."""
    ca = _ca(tmp_path)
    reg = Registry()
    spec = MLLP(host="127.0.0.1", port=9, tls=True, tls_ca_file=str(ca), tls_ca_pin=_sha(ca))
    batch = BatchConfig(max_count=2, max_wait_ms=50)
    reg.add_outbound(build_outbound_connection("OUT", spec, retry=_ONE, batch=batch))
    faulty: Any = _FaultyAuditStore("list_audit")
    check = ta.make_lane_anchor_check(faulty, enforcing=True)
    runner = _runner(store, reg, lane_anchor_check=check, claim_mode=claim_mode)
    await runner.start()
    try:
        first, second = await _queue(store), await _queue(store)
        await _wait_until(lambda: _held(runner))
        await asyncio.sleep(0.3)
        assert [await _row(store, r) for r in (first, second)] == [("pending", 0)] * 2
    finally:
        await runner.stop()


# --- every start door ----------------------------------------------------------------------


async def test_every_runner_start_door_holds_a_lane_the_store_stopped(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """A start and a restart with no raise hold the lane too; the raise is the operator route's
    answer, not the hold. Red under: ``_start_outbound_unsafe``'s ``_store_held`` arm removed,
    which resumes the lane with no connector."""
    runner = _store_stopped_runner(store, tmp_path, connection={"auto_start": False, "retry": _ONE})
    await runner.start()
    try:
        row_id = await _queue(store)
        await runner.start_outbound("OUT")
        assert _held(runner)
        await runner.restart_outbound("OUT")
        assert _held(runner)
        await asyncio.sleep(0.3)
        assert await _row(store, row_id) == ("pending", 0)
    finally:
        await runner.stop()


async def test_a_scheduler_tick_holds_a_lane_the_store_stopped(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """A window open has nobody to answer, and still holds. Red under: the start arm removed."""
    schedule = _day_schedule()
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"schedule": schedule, "retry": _ONE},
        schedule_clock=lambda: _at(9),
    )
    await runner.start()
    try:
        await runner.stop_outbound("OUT")
        row_id = await _queue(store)
        await runner._reconcile_schedule("OUT", "outbound", schedule)
        assert _held(runner)
        assert "OUT" not in runner._schedule_parked  # the engine holds it, so it pages
        await asyncio.sleep(0.3)
        assert await _row(store, row_id) == ("pending", 0)
    finally:
        await runner.stop()


async def test_a_calendar_resume_holds_a_lane_the_store_stopped(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """The reload's resume of a lane whose schedule went. Red under: the start arm removed."""
    runner = _store_stopped_runner(store, tmp_path, connection={"retry": _ONE})
    await runner.start()
    try:
        await runner.stop_outbound("OUT")
        runner._schedule_parked.add("OUT")
        row_id = await _queue(store)
        await runner._resume_unscheduled_outbound("OUT")
        assert _held(runner)
        await asyncio.sleep(0.3)
        assert await _row(store, row_id) == ("pending", 0)
    finally:
        await runner.stop()


async def test_a_rule_fired_restart_does_not_undo_the_hold(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """The ``connection_stopped`` rule path: ``_alert_control_action`` restarts with no raise.
    It used to resume the connector-less lane. Red under: the start arm removed."""
    ca = _ca(tmp_path)
    faulty: Any = _FaultyAuditStore("list_audit")
    engine = Engine(
        store,
        poll_interval=0.02,
        lane_anchor_check=ta.make_lane_anchor_check(faulty, enforcing=True),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    engine.add_registry(_outbound_registry(ca, _sha(ca), auto_start=False, retry=_ONE))
    await engine.start()
    try:
        rr = engine.registry_runner
        assert rr is not None
        row_id = await _queue(store)
        r = await _control(engine, "start", "OUT")
        assert r.status_code == 503, r.text
        assert _held(rr)
        await _alert_control_action(engine, "restart_outbound", "OUT", default_target=False)
        assert _held(rr)
        await asyncio.sleep(0.3)
        assert await _row(store, row_id) == ("pending", 0)
        # Once the store is back, the same rule's restart builds the lane and resumes it.
        faulty.fail = None
        await _alert_control_action(engine, "restart_outbound", "OUT", default_target=False)
        assert rr.outbound_running("OUT") and "OUT" in rr._destinations
        assert not rr._store_held("OUT")
    finally:
        await engine.stop()


async def test_a_refused_operator_start_records_the_held_lane_as_not_running(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """A lane that failed at boot on the store fault was never paused. The operator's 503 now
    leaves it held, and its ``connection_control`` row reads that true state. Red under: the
    start arm removed, which leaves the lane running with no connector."""
    ca = _ca(tmp_path)
    faulty: Any = _FaultyAuditStore("list_audit")
    engine = Engine(
        store,
        lane_anchor_check=ta.make_lane_anchor_check(faulty, enforcing=True),
        egress_settings=EgressSettings(deny_by_default=False),
    )
    engine.add_registry(_outbound_registry(ca, _sha(ca)))
    await engine.start()
    try:
        rr = engine.registry_runner
        assert rr is not None and rr.outbound_running("OUT")
        r = await _control(engine, "start", "OUT")
        assert r.status_code == 503, r.text
        assert _held(rr)
        rows = await _rows(store, "connection_control")
        assert [(row["running"], row["refused"]) for row in rows] == [(False, True)]
    finally:
        await engine.stop()


async def test_a_start_outside_the_window_leaves_the_calendar_park_standing(
    store: MessageStore, tmp_path: Path, judged: None
) -> None:
    """An operator start of a store-held lane outside its window holds it, and the park stays
    the calendar's, whose queue grows by design, so it does not page as a fault hold. The
    window open's start then holds it as the engine's, and a window close silences it again.
    Red under: the hold moving the calendar park to the engine whatever the window, or the page
    test not reading the window."""
    schedule = _day_schedule()
    hour = [20]  # outside 08:00-17:00
    runner = _store_stopped_runner(
        store,
        tmp_path,
        connection={"schedule": schedule, "retry": _ONE},
        schedule_clock=lambda: _at(hour[0]),
    )
    await runner.start()
    try:
        await runner.stop_outbound("OUT")
        runner._schedule_parked.add("OUT")  # the calendar's park, as its window close leaves it
        await runner.start_outbound("OUT")
        assert not runner.outbound_running("OUT")
        assert "OUT" in runner._schedule_parked and "OUT" not in runner._gate_parked
        assert runner._pages_suppressed("OUT")
        await runner.restart_outbound("OUT")  # the restart door keeps the calendar's park too
        assert "OUT" in runner._schedule_parked and "OUT" not in runner._gate_parked
        hour[0] = 9
        await runner._reconcile_schedule("OUT", "outbound", schedule)
        assert _held(runner) and not runner._pages_suppressed("OUT")
        hour[0] = 20  # the window closes on a held lane, which reads not running
        assert runner._pages_suppressed("OUT")
    finally:
        await runner.stop()
